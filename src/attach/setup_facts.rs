//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/attach.rs
//! What the preparation of a session found and fixed: every later attach,
//! rebuild and report reads these facts, none writes them.

use super::*;

owned_state! {
    pub(super) struct SetupFacts {
        policy: CapturePolicy,
        /// The embedded flavor this session was set up with, checked at the
        /// gate before anything loaded. Grouping and output evidence read
        /// this, never a re-read of the global cache.
        embedded_flavor: EmbeddedFlavor,
        /// How this session hooks. Static endpoint twins load with attach type 48
        /// under multi, so the attach path must match the load decision.
        way: AttachWay,
        /// Dynamic (loader/export) probes attach through uprobe-multi links.
        /// Set at preparation from [`dynamic_multi_links`]: multi backend plus
        /// a proven kernel pid filter. The load flags and every dynamic attach
        /// read this one decision, so they cannot disagree.
        dynamic_multi: bool,
        uprobe_scope: UProbeScope,
        /// This session prepared with the production journal object (entry/return
        /// roots swapped for the journal pair). Attach naming resolves the
        /// journal pair for journal sessions.
        journal: bool,
        /// This journal session rides `--key-sizes` length capture: length
        /// endpoints link the length pair. Meaningless (always false) without
        /// `journal`.
        key_sizes: bool,
        /// Reserved once before BPF preparation, in process-local allocation order.
        /// Collection identity only; this grants no capture or lifetime authority.
        counter_collection_generation: NonZeroU64,
        /// Approved mechanism ids the `MECH_SHAPE` publication could not
        /// fit (JK-22a): the official-first subset published, count gapped.
        unpublished_mechanisms: u64,
    }
}

impl SetupFacts {
    #[allow(clippy::too_many_arguments)] // One fact each, all known at the same moment.
    pub(super) fn new(
        policy: CapturePolicy,
        embedded_flavor: EmbeddedFlavor,
        way: AttachWay,
        dynamic_multi: bool,
        uprobe_scope: UProbeScope,
        journal: bool,
        key_sizes: bool,
        counter_collection_generation: NonZeroU64,
        unpublished_mechanisms: u64,
    ) -> Self {
        Self {
            policy,
            embedded_flavor,
            way,
            dynamic_multi,
            uprobe_scope,
            journal,
            key_sizes,
            counter_collection_generation,
            unpublished_mechanisms,
        }
    }

    pub(super) const fn policy(&self) -> CapturePolicy {
        self.policy
    }

    pub(super) const fn flavor(&self) -> EmbeddedFlavor {
        self.embedded_flavor
    }

    pub(super) fn way(&self) -> &AttachWay {
        &self.way
    }

    pub(super) fn backend(&self) -> AttachBackend {
        self.way.backend()
    }

    pub(super) const fn dynamic_multi(&self) -> bool {
        self.dynamic_multi
    }

    pub(super) const fn uprobe_scope(&self) -> UProbeScope {
        self.uprobe_scope
    }

    pub(super) const fn journal(&self) -> bool {
        self.journal
    }

    pub(super) const fn key_sizes(&self) -> bool {
        self.key_sizes
    }

    pub(super) const fn counter_collection_generation(&self) -> NonZeroU64 {
        self.counter_collection_generation
    }

    pub(super) const fn unpublished_mechanisms(&self) -> u64 {
        self.unpublished_mechanisms
    }
}
