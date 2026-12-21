//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/session.rs

use super::*;

impl Session {
    pub(crate) fn bind_exec(
        &self,
        view: &crate::process::ProcessView,
        serial: u64,
        record: &p11scope_ebpf_common::DiscoveryRecord,
    ) -> Option<ExecBinding> {
        if self.mutation_stopped()
            || !matches!(self.uprobe_scope, UProbeScope::OneProcess(pid) if pid.get() == view.pid())
        {
            return None;
        }
        ExecBinding::bind(
            self.pid_lifecycle.as_ref()?,
            &self.discovery_domain,
            view,
            serial,
            record,
        )
    }

    pub(crate) fn prepare_preservation(
        &mut self,
        binding: &ExecBinding,
        view: &crate::process::ProcessView,
        serial: u64,
        slots: &[Slot],
        ordinary: &[Slot],
        objects: &PinnedObjects,
    ) -> Option<PreservationReceipt> {
        if self.mutation_stopped() {
            reexec_diagnostic::observe!(self, |diag| {
                diag.note(
                    DiagnosticPhase::Rearm,
                    DiagnosticOutcome::Stopped,
                    [None; 4],
                );
            });
            return None;
        }
        let loss = match self.read_pid_health() {
            Ok(loss) => loss,
            Err(_) => {
                reexec_diagnostic::observe!(self, |diag| {
                    diag.note(
                        DiagnosticPhase::Rearm,
                        DiagnosticOutcome::NoHealth,
                        [None; 4],
                    );
                });
                return None;
            }
        };
        let sides = self.current_static_sides();
        let pairs = pid_continuity::CurrentPairs {
            book: &self.pid_pairs,
            links: &self.links,
            sides: &sides,
            retained: &self.retained_static,
        };
        let Some(tap) = self.pid_lifecycle.as_ref() else {
            reexec_diagnostic::observe!(self, |diag| {
                diag.note(
                    DiagnosticPhase::Rearm,
                    DiagnosticOutcome::Unavailable,
                    [None; 4],
                );
            });
            return None;
        };
        let Some(receipt) = pairs.prepare(
            binding,
            tap,
            &self.discovery_domain,
            view,
            serial,
            slots,
            ordinary,
            objects,
            loss,
        ) else {
            reexec_diagnostic::observe!(self, |diag| {
                diag.note(
                    DiagnosticPhase::Rearm,
                    DiagnosticOutcome::NoPairs,
                    [
                        Some(slots.len() as u64),
                        Some(ordinary.len() as u64),
                        None,
                        None,
                    ],
                );
            });
            return None;
        };
        let valid = pairs.validate(
            &receipt,
            binding,
            tap,
            &self.discovery_domain,
            view,
            serial,
            objects,
            loss,
            || {
                self.discovery_consumer
                    .as_ref()
                    .map(events::discovery_drain_positions)
            },
        );
        reexec_diagnostic::observe!(self, |diag| {
            diag.note(
                DiagnosticPhase::Rearm,
                if valid {
                    DiagnosticOutcome::Preserved
                } else {
                    DiagnosticOutcome::NoValidation
                },
                [Some(slots.len() as u64), None, None, None],
            );
        });
        valid.then_some(receipt)
    }

    pub(crate) fn prepare_completed_rearm(
        &mut self,
        binding: &ExecBinding,
        view: &crate::process::ProcessView,
        serial: u64,
        slots: &[Slot],
        ordinary: &[Slot],
        objects: &PinnedObjects,
    ) -> Option<CompletedRearmReceipt> {
        if self.mutation_stopped() {
            return None;
        }
        let loss = self.read_pid_health().ok()?;
        let tap = self.pid_lifecycle.as_ref()?;
        let sides = self.current_static_sides();
        let pairs = pid_continuity::CurrentPairs {
            book: &self.pid_pairs,
            links: &self.links,
            sides: &sides,
            retained: &self.retained_static,
        };
        let receipt = pairs.prepare_completed_rearm(
            binding,
            tap,
            &self.discovery_domain,
            view,
            serial,
            slots,
            ordinary,
            objects,
            loss,
        )?;
        let health = &mut self.pid_health;
        let ebpf = &self.ebpf;
        let limit = self.prepared_owner_limit;
        let consumer = &self.discovery_consumer;
        let valid = pairs.validate_completed_rearm(
            &receipt,
            binding,
            tap,
            &self.discovery_domain,
            view,
            serial,
            objects,
            || {
                let loss = read_pid_health_with(ebpf, health, limit, tap).ok()?;
                Some((
                    loss,
                    consumer.as_ref().map(events::discovery_drain_positions)?,
                ))
            },
        );
        (valid && !self.mutation_stopped()).then_some(receipt)
    }

    pub(crate) fn validate_completed_rearm(
        &mut self,
        receipt: &CompletedRearmReceipt,
        binding: &ExecBinding,
        view: &crate::process::ProcessView,
        serial: u64,
        objects: &PinnedObjects,
    ) -> bool {
        if self.mutation_stopped() {
            return false;
        }
        let Some(tap) = self.pid_lifecycle.as_ref() else {
            return false;
        };
        let sides = self.current_static_sides();
        let pairs = pid_continuity::CurrentPairs {
            book: &self.pid_pairs,
            links: &self.links,
            sides: &sides,
            retained: &self.retained_static,
        };
        let health = &mut self.pid_health;
        let ebpf = &self.ebpf;
        let limit = self.prepared_owner_limit;
        let consumer = &self.discovery_consumer;
        pairs.validate_completed_rearm(
            receipt,
            binding,
            tap,
            &self.discovery_domain,
            view,
            serial,
            objects,
            || {
                let loss = read_pid_health_with(ebpf, health, limit, tap).ok()?;
                Some((
                    loss,
                    consumer.as_ref().map(events::discovery_drain_positions)?,
                ))
            },
        ) && !self.mutation_stopped()
    }

    pub(crate) fn validate_preservation(
        &mut self,
        receipt: &PreservationReceipt,
        binding: &ExecBinding,
        view: &crate::process::ProcessView,
        serial: u64,
        objects: &PinnedObjects,
    ) -> bool {
        if self.mutation_stopped() {
            reexec_diagnostic::observe!(self, |diag| {
                diag.note(
                    DiagnosticPhase::Preflight,
                    DiagnosticOutcome::Stopped,
                    [None; 4],
                );
            });
            return false;
        }
        let Ok(loss) = self.read_pid_health() else {
            reexec_diagnostic::observe!(self, |diag| {
                diag.note(
                    DiagnosticPhase::Preflight,
                    DiagnosticOutcome::NoHealth,
                    [None; 4],
                );
            });
            return false;
        };
        let Some(tap) = self.pid_lifecycle.as_ref() else {
            reexec_diagnostic::observe!(self, |diag| {
                diag.note(
                    DiagnosticPhase::Preflight,
                    DiagnosticOutcome::Unavailable,
                    [None; 4],
                );
            });
            return false;
        };
        let sides = self.current_static_sides();
        let pairs = pid_continuity::CurrentPairs {
            book: &self.pid_pairs,
            links: &self.links,
            sides: &sides,
            retained: &self.retained_static,
        };
        let valid = pairs.validate(
            receipt,
            binding,
            tap,
            &self.discovery_domain,
            view,
            serial,
            objects,
            loss,
            || {
                self.discovery_consumer
                    .as_ref()
                    .map(events::discovery_drain_positions)
            },
        );
        reexec_diagnostic::observe!(self, |diag| {
            diag.note(
                DiagnosticPhase::Preflight,
                if valid {
                    DiagnosticOutcome::Preserved
                } else {
                    DiagnosticOutcome::NoValidation
                },
                [None; 4],
            );
        });
        valid
    }
}
