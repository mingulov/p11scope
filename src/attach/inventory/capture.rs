//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The owned Inventory capture facade (Task 6 C3): one caller-flavor
//! Inventory object behind `Prepared → Active → Retiring → Retired` (plus
//! `Failed`, which always keeps its retirement capability). Callers never
//! see `Ebpf`, maps, or links; they hand in attach-set deltas and get
//! receipts, bounded witness batches, cookie answers, and lifecycle records.
//!
//! Invariants (task6-native-feed-plan §3.2):
//!
//! - (a) `extend` validates every new entry the way private activation
//!   does: retained pin unchanged before and after, ABI equal to the pin,
//!   `id < N`, and its ENDPOINT_OBJECT binding published (and read back)
//!   before its link exists. The lifecycle roots attach once, on the first
//!   extend; entries attach incrementally and only for IDs this capture has
//!   not handled.
//! - (b) A failed entry keeps any link it acquired in custody and appears
//!   in the receipt; every other endpoint stays active. A failed ID is never
//!   retried (its ENDPOINT_OBJECT cell may already be committed).
//! - (c) `Failed` always holds the retirement capability.
//! - (d) Every read is bounded by a positive row/record count and a
//!   deadline; a zero window is refused.
//! - (e) PID scope uses `UProbeScope::OneProcess(pid)` for entries, the
//!   original pidfd custody, and a custody check after every attached
//!   entry: a link acquired after the original exited may name a reused
//!   PID, so the capture fails and retires instead of extending further.
//!   Custody is re-polled on every `custody()` and witness read, in every
//!   phase (retiring and retired reads too). A
//!   thread-group leader that exited while other threads run (its
//!   `/proc/<pid>/stat` state reads `Z`) silences the OneProcess entries
//!   although the pidfd stays live (privileged probe
//!   `privileged_inventory_capture_pid_scope_leader_exit_probe_lp64`), so
//!   it, an observed exec, and any lifecycle loss (ring loss, a malformed
//!   record, a failed discovery quantum) make custody `PidUnproven`.
//!   System scope has no custody: the earliest lifecycle loss rides every
//!   later witness batch as a sticky `lifecycle_loss` instead.
//! - (f) Backends (C5.11): Singles attaches one perf link per entry. Multi
//!   attaches each extend's entries as uprobe-multi attach groups, one per
//!   (object, entry program): every member is published before the group's
//!   link exists, the pin is checked before and after the group, custody
//!   after it. A group is an immutable offset set: a later extend adds new
//!   groups and never touches an existing one, no endpoint is ever a member
//!   of two live groups, and nothing detaches a group (or any member of
//!   one) before stop, which closes every group whole. Should a member
//!   ever need retirement or replacement before stop, the explicit group
//!   rebuild rule applies (system-scale plan Task 2.3: retire the whole
//!   group, publish the gap, then rebuild or demote it whole); there is no
//!   such path today, because endpoints only grow, a failed endpoint is
//!   never retried, and a changed pin demotes coverage, not links. The
//!   kernel isolates refused sites (bisect), so they fail one by one; a
//!   post-attach failure fails every member, its links kept in custody.
//!   Scope filtering (C5.11 security review): System scope links use
//!   pid 0 (every process is in scope). PID scope links name the target
//!   (the kernel pid filter, which holds the target's task: a process
//!   that later reuses the PID never fires them) and keep the in-BPF
//!   PID_FILTER tgid guard as defence in depth. `prepare` admits a
//!   PID-scoped Multi capture only when the functional probe
//!   ([`crate::attach::kernel_multi_pid_filter`]) proved the kernel filter
//!   covers every thread; a pid-0 group under PID scope would rest on the
//!   tgid *number* alone, which a reused PID passes.
//! - (g) Health: a counter rise is a `health_regression` (once per rise);
//!   unreadable health or a poisoned OWNER_CTL is a non-sticky
//!   `health_unproven` that only withholds that pass's watches.
//!
//! Costs: Singles holds one perf link and one FD per attached endpoint;
//! Multi one FD per attach group (plus one per kernel-isolated refused
//! site's split), both plus two roots and the DISCOVERY ring. `prepare`
//! raises RLIMIT_NOFILE and refuses with [`CaptureCapacityLimited`]
//! (`fds`) unless the backend's link bound + 3 + a reserve fit.
//! Retained objects are shared clones of the attach set's open files (no
//! new FDs). A witness read costs two syscalls per visited row, keeps a
//! seen set bounded by the pair limit P, and rechecks at most
//! [`PIN_RECHECK_PER_READ`] held object pins; the count refresh then
//! re-reads witnessed rows within the same window (one batch step where
//! the kernel has it, else a per-key walk); a cookie query is one
//! syscall plus two pidfd polls.
#![cfg_attr(not(test), allow(dead_code))]

pub(crate) use super::activation::InfoTeardown;
use super::activation::{
    ActiveInventory, InventoryEndpoint, InventoryGroupRequest, InventoryHealthSnapshot,
    InventoryLinkIdentity, InventoryLinkIo, InventoryLinked, InventoryState, InventoryTargets,
    RetiredInventory, RetiringInventory, attach_published_entry_with, attach_published_return_with,
    require_live_pid_custody, service_inventory_discovery_with, validate_entry,
};
use super::callers::{CallerRowFault, CallerUseCursor, CallerUseIo};
use super::{AttachBackend, PreparedInventory, Scope};
#[cfg(test)]
pub(crate) use crate::attach::selected_detailed::baseline::scripted_observation;
pub(crate) use crate::attach::selected_detailed::baseline::{
    BindingObservation, CallerImageObservation,
};
use crate::bpf_maps::Ebpf;
use crate::capacity::{CallerBudget, InventoryBudget};
use crate::discovery::identity::{
    FileAnswer, LAST_READING_TIME, PinnedObjectId, RetainedInventoryTarget, SOON, answers_by,
};
use crate::discovery::inventory_attach_set::{
    AttachEndpoint, AttachObjectId, EndpointId, InventoryAttachSet, TargetDelta,
};
use crate::process::PidPin;
use anyhow::{Context as _, Result, bail, ensure};
use p11scope_ebpf_common::inventory_callers::{CallerObjectKey, CallerObjectUse};
use p11scope_ebpf_common::{
    DISCOVERY_KIND_EXEC, DiscoveryRecord, ImageIdentity, ImageIdentityControl, ThreadOwnerControl,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub(crate) use self::book::*;
pub(crate) use self::budgets::*;
use self::custody_poll::*;
pub(crate) use self::file_changes::*;
use self::group_extend::*;
use self::info_extend::*;
pub(crate) use self::live::*;
pub(crate) use self::receipts::*;
pub(crate) use self::retiring_capture::*;
pub(crate) use self::scope::*;
use self::service::*;
use self::witness_reads::*;

mod book;
mod budgets;
mod custody_poll;
mod file_changes;
mod group_extend;
mod info_extend;
mod live;
mod receipts;
mod retiring_capture;
mod scope;
mod service;
mod witness_reads;

#[cfg(test)]
mod domain_mint_tests {
    use super::*;

    #[test]
    fn domain_mint_refuses_zero_and_exhaustion_without_reusing_identity() {
        for initial in [0, u64::MAX] {
            let counter = AtomicU64::new(initial);
            assert!(mint_domain_from(&counter).is_err());
            assert_eq!(counter.load(Ordering::Relaxed), initial);
        }
        let counter = AtomicU64::new(u64::MAX - 1);
        let last = mint_domain_from(&counter).unwrap();
        assert_eq!(last, NativeDomainId(u64::MAX - 1));
        assert!(mint_domain_from(&counter).is_err());
        assert_eq!(counter.load(Ordering::Relaxed), u64::MAX);
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod cgroup_tests;

#[cfg(test)]
mod privileged_tests;
