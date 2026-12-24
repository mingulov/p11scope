//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach.rs
//! What a session can prove about the images and calls it watches. Facts of
//! the start are written once, each by its own method.

use super::*;

owned_state! {
    pub(super) struct Proofs {
        /// Its drop fails the coverage cell, so it goes before the programs
        /// that read it.
        image_coverage: image_query::CoverageControl,
        image_query: Option<image_query::ImageQueryOwner>,
        /// Hook links, watched files and the refusal reason when instance
        /// routing is unavailable. It names its links; the programs own them.
        instance: InstanceTracking,
        trace_coverage: Option<detailed_identity::TraceCoverage>,
        trace: Option<detailed_identity::ProofSession>,
        /// Receipt-bound object rows for 608-byte decode, kept by an attested
        /// start only. `None` everywhere else keeps those lanes 368-byte-only.
        object_decode: Option<ObjectDecodeTable>,
        /// Linkage of the attachment the attested start sealed: `None` until a
        /// seal succeeds. The producers drain takes its linkage from this
        /// fact, never from a literal.
        sealed_journal_linked: Option<bool>,
    }
}

impl Proofs {
    pub(super) fn new(
        image_coverage: image_query::CoverageControl,
        image_query: Option<image_query::ImageQueryOwner>,
    ) -> Self {
        Self {
            image_coverage,
            image_query,
            instance: InstanceTracking::default(),
            trace_coverage: None,
            trace: None,
            object_decode: None,
            sealed_journal_linked: None,
        }
    }

    /// No image proof holds from now on.
    pub(super) fn fail_images(&self) {
        self.image_coverage.fail();
    }

    pub(super) fn image_coverage(&self) -> &image_query::CoverageControl {
        &self.image_coverage
    }

    pub(super) fn image_query(&self) -> Option<&image_query::ImageQueryOwner> {
        self.image_query.as_ref()
    }

    pub(super) fn image_query_mut(&mut self) -> Option<&mut image_query::ImageQueryOwner> {
        self.image_query.as_mut()
    }

    pub(super) fn instance(&self) -> &InstanceTracking {
        &self.instance
    }

    pub(super) fn instance_mut(&mut self) -> &mut InstanceTracking {
        &mut self.instance
    }

    pub(super) fn start_instance(
        &mut self,
        ebpf: &mut Ebpf,
        prepared: instance::PreparedInstanceTracking,
    ) {
        self.instance = InstanceTracking::start(ebpf, &self.image_coverage, prepared);
    }

    /// As [`Self::start_instance`], and a partly attached set of hooks stays
    /// with the session that prepares its selection.
    pub(super) fn start_selected_instance(
        &mut self,
        ebpf: &mut Ebpf,
        prepared: instance::PreparedInstanceTracking,
    ) {
        self.instance = InstanceTracking::start_selected(ebpf, &self.image_coverage, prepared);
    }

    /// The hooks that follow processes are up, since this moment at the latest.
    pub(super) fn lifecycle_up(&mut self, scope: &Scope) {
        self.trace_coverage =
            detailed_identity::TraceCoverage::after_activation(scope, monotonic_ns());
    }

    pub(super) fn trace_coverage(&self) -> Option<detailed_identity::TraceCoverage> {
        self.trace_coverage
    }

    pub(super) fn trace(&self) -> Option<&detailed_identity::ProofSession> {
        self.trace.as_ref()
    }

    pub(super) fn prove_trace(&mut self, proof: detailed_identity::ProofSession) {
        self.trace = Some(proof);
    }

    pub(super) fn keep_object_rows(&mut self, table: ObjectDecodeTable) {
        self.object_decode = Some(table);
    }

    pub(super) fn object_rows(&self) -> Option<&Arc<ObjectRows>> {
        self.object_decode.as_ref().map(|table| &table.rows)
    }

    pub(super) fn sealed(&mut self, attached: &AttachedSemanticSet) {
        retain_sealed_linkage(&mut self.sealed_journal_linked, attached);
    }

    pub(super) fn journal_linked(&self) -> bool {
        drain_linkage_from_sealed(self.sealed_journal_linked)
    }
}
