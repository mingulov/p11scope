//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach.rs

use super::*;

pub(crate) struct OwnedPauseGeneration {
    pub(super) tgid: u32,
    pub(super) generation: NonZeroU64,
}

impl OwnedPauseGeneration {
    #[allow(dead_code)] // Task 8 invokes the reviewed owned-run Engine route.
    pub(crate) fn from_owned_child(child: &OwnedChild) -> Self {
        Self {
            tgid: child.pid(),
            generation: child.generation(),
        }
    }
}

pub(super) fn pause_key_for(
    scope: &Scope,
    capability: Option<&OwnedPauseGeneration>,
) -> Result<Option<PauseKey>> {
    match (scope, capability) {
        (_, None) => Ok(None),
        (Scope::Pid(pid), Some(capability)) if *pid == capability.tgid => Ok(Some(PauseKey {
            tgid: capability.tgid,
            pad: 0,
            generation_token: capability.generation.get(),
        })),
        (Scope::Pid(pid), Some(capability)) => bail!(
            "owned pause generation PID {} does not match selected PID {pid}",
            capability.tgid
        ),
        (Scope::Cgroup { .. }, Some(capability)) => {
            // A run-tree session binds its owned generation to the
            // run cgroup: the key names the owned child, proven by
            // live membership through the retained descriptor.
            crate::scope::scope_names_child(scope, capability.tgid)?;
            Ok(Some(PauseKey {
                tgid: capability.tgid,
                pad: 0,
                generation_token: capability.generation.get(),
            }))
        }
        (Scope::System, Some(_)) => {
            bail!("owned pause generation requires PID or run-cgroup scope")
        }
    }
}

pub(crate) use crate::clock::monotonic_ns;

pub(super) fn detach_wall_ms_since(start: std::time::Instant) -> u64 {
    start.elapsed().as_millis().min(u128::from(u64::MAX)) as u64
}

/// Next recorded detach wall time: a detach that finds no links keeps
/// the real teardown's time instead of overwriting it with ~0 ms.
pub(crate) fn record_detach_wall_ms(previous_ms: u64, detached_any: bool, elapsed_ms: u64) -> u64 {
    if detached_any {
        elapsed_ms
    } else {
        previous_ms
    }
}

impl Session {
    /// Stamps attach completion with one CLOCK_MONOTONIC read (T2, G-14).
    /// Called once at loop entry, when the session is fully attached; later
    /// discovery-driven attaches do not re-stamp it.
    pub(crate) fn note_attach_complete(&mut self) {
        self.attached_at.note_complete(monotonic_ns());
    }

    /// Retained `SLOT_OBJECT` publication failures (userspace state).
    pub(crate) fn slot_object_failures(&self) -> u64 {
        self.attach.slot_object_failures()
    }

    /// The attach-completion stamp, if the session reached its loop.
    pub(crate) fn attach_mono_ns(&self) -> Option<u64> {
        self.attached_at.complete_ns()
    }

    /// `p11scope: timing: startup …` load/attach split (startup T1):
    /// `-v`-only. Counter sessions skip the static attach (`n/a`).
    pub(super) fn startup_session_split_line(
        load_ms: Option<u64>,
        static_attach_ms: Option<u64>,
    ) -> String {
        fn ms(value: Option<u64>) -> String {
            match value {
                Some(ms) => format!("{ms}ms"),
                None => "n/a".to_string(),
            }
        }
        format!(
            "p11scope: timing: startup session_load={} static_attach={}",
            ms(load_ms),
            ms(static_attach_ms)
        )
    }

    /// Wall time the producer detach took, in whole milliseconds; zero
    /// when detach never ran. Reports read this before publication (the
    /// terminal callback publishes before the producers detach), so they
    /// carry pre-publication detach work only.
    pub(crate) fn detach_wall_ms(&self) -> u64 {
        self.detach.wall_ms()
    }

    /// The retained attach-complete instant for one slot, if it ever
    /// attached in this session (packet 6.13: per-provider evidence reads
    /// these, never the once-only session stamp).
    pub(crate) fn slot_attached_at(&self, slot: u32) -> Option<u64> {
        self.attached_at.slot(slot)
    }

    /// The first attach for one attach point over every slot that ever
    /// held it (a replaced probe keeps its first attach): the attach call's
    /// begin instant, when the clock read, and its completion stamp.
    pub(crate) fn key_first_attach(
        &self,
        key: crate::plan::AttachKey,
    ) -> Option<(Option<u64>, u64)> {
        self.attached_at.point(&key)
    }

    /// The owned child's generation as `PID_FILTER` holds it now. The pause
    /// cell refuses to arm when it no longer names that child.
    pub(crate) fn pause_filter_token(&self) -> Result<u64> {
        let tgid = self
            .pause_cell
            .owned_tgid()
            .context("this session has no owned pause generation")?;
        let pid_filter: HashMap<_, u32, u64> = HashMap::try_from(
            crate::bpf_maps::scope_filter::pids::map(&self.ebpf).context("PID_FILTER map")?,
        )?;
        pid_filter
            .get(&tgid, 0)
            .context("reading back owned PID_FILTER generation token")
    }

    /// The pause cell, for the pause owner: nobody else can use it.
    pub(crate) fn pause_cell(&mut self) -> &mut PauseCell {
        &mut self.pause_cell
    }
}
