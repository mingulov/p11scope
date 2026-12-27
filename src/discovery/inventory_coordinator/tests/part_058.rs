
// Set-up steps of `NativeScene` that several tests share.
impl NativeScene {
    /// A later count of the image (41, 1) on the first endpoint, with no
    /// row, as the reader sends it. The rows' anchor keeps the batch default,
    /// apart from the read's instant, so a check can tell which of the two the
    /// product took. Gives the instant before the read; it is stamped one later.
    pub(super) fn count_only_read(&mut self, count: u64) -> u64 {
        let at = self.stamps.tick();
        let mut batch = witness_batch();
        batch.domain = self.domain;
        batch.counts = vec![crate::attach::capture::CallerCountUpdate {
            image: p11scope_ebpf_common::ImageIdentity {
                task_cookie: 41,
                exec_id: 1,
            },
            object: self.scene.delta.endpoints[0].object,
            count,
        }];
        batch.health.discovery_counters = Some([0; 5]);
        batch.health_read_ns = at;
        batch.rows_read_ns = at + 1;
        batch.counts_read_ns = at + 1;
        self.stage(NativeBatch::Witness(Box::new(batch)));
        at
    }

    /// A second provider, `b.so`, whose first endpoint is the first
    /// provider's: both claim that place. Gives both paths.
    pub(super) fn add_second_provider(&mut self) -> (std::path::PathBuf, std::path::PathBuf) {
        use crate::discovery::inventory_attach_set::tests as fx;
        let b = fx::provider(&self.scene._dir, "b.so", "provider-b");
        let a = self.scene.path.clone();
        self.scene.pins = fx::pass_pins(&[(&a, "sha-a"), (&b, "sha-b")]);
        let policy =
            crate::plan::AdmissionPolicy::Inventory(self.scene.coordinator.attach_set.budget());
        let absorbed = self.scene.coordinator.attach_set.absorb(
            &fx::lower_named(
                std::slice::from_ref(&fx::module_with_targets(
                    &self.scene.pins,
                    &b,
                    &[(&a, 0x1000)],
                )),
                &self.scene.pins,
                policy,
            ),
            &self.scene.pins,
        );
        self.scene.verdicts.extend(absorbed.verdicts);
        (a, b)
    }

    /// Records the provider at `path` again with no endpoints, so it is no
    /// longer a member of any.
    pub(super) fn drop_membership(&mut self, path: &std::path::Path) {
        use crate::discovery::inventory_attach_set::tests as fx;
        let policy =
            crate::plan::AdmissionPolicy::Inventory(self.scene.coordinator.attach_set.budget());
        let absorbed = self.scene.coordinator.attach_set.absorb(
            &fx::lower_named(
                std::slice::from_ref(&fx::module(&self.scene.pins, path, &[])),
                &self.scene.pins,
                policy,
            ),
            &self.scene.pins,
        );
        self.scene.verdicts.extend(absorbed.verdicts);
    }

    /// The calls on the caller's edge to the module whose path holds `needle`.
    pub(super) fn edge_count(&self, caller: CallerId, needle: &str) -> Option<u64> {
        let registry = &self.scene.coordinator.registry;
        registry
            .edges()
            .find(|edge| {
                edge.caller == caller
                    && registry
                        .module(edge.module)
                        .is_some_and(|module| module.paths.iter().any(|path| path.contains(needle)))
            })
            .map(|edge| edge.entry_count)
    }
}
