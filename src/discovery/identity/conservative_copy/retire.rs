//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/identity/conservative_copy.rs

use super::*;

/// Files-only retirement handoff: old-canonical files with no live alias
/// move here during installed reclaim instead of being dropped. The lane
/// closes them after the same Session's joined terminal detach via
/// `close_some`; chained graphs link through `prev`.
#[derive(Debug)]
pub(crate) struct RetiredFileHandoff {
    pub(super) files: Vec<Arc<std::fs::File>>,
    pub(crate) prev: Option<Box<RetiredFileHandoff>>,
    pub(super) lease: Option<ResourceLease>,
    pub(super) reserved: usize,
}

impl RetiredFileHandoff {
    /// One boxed handoff plus an exact `files`-slot Vec, with padding.
    pub(crate) fn bytes(files: usize) -> usize {
        std::mem::size_of::<Self>()
            .saturating_add(OWNED_ALLOCATION_PADDING)
            .saturating_add(files.saturating_mul(std::mem::size_of::<Arc<std::fs::File>>()))
            .saturating_add(OWNED_ALLOCATION_PADDING)
    }

    /// One reservation covering the box and the exact-capacity Vec.
    pub(crate) fn reserve(
        files: usize,
        reserve: &SemanticResourceReserver,
    ) -> Result<Box<Self>, GraphRefusal> {
        let lease = reserve
            .reserve(Self::bytes(files))
            .map_err(GraphRefusal::Storage)?;
        Ok(Box::new(Self {
            files: Vec::with_capacity(files),
            prev: None,
            lease: Some(lease),
            reserved: files,
        }))
    }

    /// Drops at most `max` file shares, head first then the `prev` chain.
    /// Returns true only when every link is empty.
    pub(crate) fn close_some(&mut self, max: usize) -> bool {
        let head = self.files.len().min(max);
        self.files.drain(..head);
        let budget = max - head;
        if budget > 0
            && let Some(prev) = self.prev.as_mut()
        {
            prev.close_some(budget);
        }
        self.is_empty()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.files.is_empty() && self.prev.as_ref().is_none_or(|prev| prev.is_empty())
    }

    pub(super) fn push(&mut self, file: &Arc<std::fs::File>) -> Result<(), ()> {
        if self.files.len() >= self.reserved {
            return Err(());
        }
        self.files.push(Arc::clone(file));
        Ok(())
    }

    #[cfg(test)]
    pub(in crate::discovery::identity) fn len_for_test(&self) -> usize {
        self.files.len()
    }
}

pub(super) fn claim_id(claims: &ViewClaims, bucket: u8, index: usize) -> Option<PinnedObjectId> {
    match bucket {
        0 => claims.tables.get(index).copied(),
        1 => claims.targets.get(index).map(|(id, _)| *id),
        _ => claims.pins.get(index).copied(),
    }
}

pub(super) fn copy_raw(
    copy: &mut Option<RawObjectInstance>,
    original: &RawObjectInstance,
) -> Option<RawObjectInstance> {
    if copy.is_none() {
        *copy = Some(RawObjectInstance {
            mount_namespace: original.mount_namespace,
            key: original.key,
            path: String::with_capacity(original.path.len()),
            prearm: original.prearm,
            pre_copy_up: original.pre_copy_up,
        });
        return None;
    }
    if copy_text(&mut copy.as_mut()?.path, &original.path) {
        copy.take()
    } else {
        None
    }
}

impl PinnedObjects {
    pub(crate) fn poll_conservative_copy(
        &self,
        cursor: &mut PinnedConservativeCursor,
        selection: &ConservativePinSelection,
        reserve: &SemanticResourceReserver,
        work: usize,
    ) -> Result<GraphStep, GraphRefusal> {
        if work == 0 {
            return Ok(GraphStep::Yielded);
        }
        cursor.check_pool(selection, reserve)?;
        if let Some(fence) = cursor.fence {
            fence.check(self, selection)?;
        } else {
            SourceFence::new(self, selection)?;
        }
        if matches!(
            cursor.phase,
            Phase::Rebinding | Phase::RebindAborted | Phase::Reclaim | Phase::Reclaimed
        ) {
            return Err(GraphRefusal::Cancelled);
        }
        for _ in 0..work {
            cursor.advance(self, selection, reserve)?;
            if cursor.phase == Phase::Ready {
                return Ok(GraphStep::Ready);
            }
        }
        Ok(GraphStep::Advanced)
    }
}

/// Deallocates the SAME unique slice allocation without an O(N) typed Drop
/// loop. Only the drained `(String,u64)` path above and resource-free test
/// probes may call this. No ManuallyDrop value is stored or exposed.
///
/// # Safety
/// Caller must immediately establish actual exclusive Arc::get_mut/noWeak,
/// drain ALL owned element resources (leaving valid bits), and transfer the
/// original Arc without callback/observer/alias exposure. This function
/// reconstructs exactly once with identical allocation, len, and Global.
pub(in crate::discovery::identity) unsafe fn deallocate_drained_unique_arc<T>(original: Arc<[T]>) {
    use std::mem::ManuallyDrop;
    // ManuallyDrop<T> has identical layout AND bit validity to T:
    // https://doc.rust-lang.org/std/mem/struct.ManuallyDrop.html
    // Arc::from_raw permits equal-size/alignment retyping of the original
    // Global allocation; slice pointer cast retains the exact length:
    // https://doc.rust-lang.org/std/sync/struct.Arc.html#method.from_raw
    let raw = Arc::into_raw(original);
    let raw = raw as *const [ManuallyDrop<T>];
    // SAFETY: caller's unique original, same size/alignment/metadata/Global,
    // valid elements, resources already individually disposed, one recovery.
    drop(unsafe { Arc::from_raw(raw) });
}

const _: () = {
    use std::mem::{ManuallyDrop, align_of, needs_drop, size_of};
    assert!(needs_drop::<(String, u64)>());
    assert!(!needs_drop::<ManuallyDrop<(String, u64)>>());
    assert!(size_of::<(String, u64)>() == size_of::<ManuallyDrop<(String, u64)>>());
    assert!(align_of::<(String, u64)>() == align_of::<ManuallyDrop<(String, u64)>>());
};
