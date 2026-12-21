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

pub(crate) fn monotonic_ns() -> Option<u64> {
    let mut timestamp = std::mem::MaybeUninit::<libc::timespec>::uninit();
    // SAFETY: `clock_gettime` initializes `timestamp` on success.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, timestamp.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: the successful call above initialized `timestamp`.
    let timestamp = unsafe { timestamp.assume_init() };
    let seconds = u64::try_from(timestamp.tv_sec).ok()?;
    let nanos = u64::try_from(timestamp.tv_nsec).ok()?;
    seconds.checked_mul(1_000_000_000)?.checked_add(nanos)
}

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
        self.attach_mono_ns = monotonic_ns();
    }

    /// Retained `SLOT_OBJECT` publication failures (userspace state).
    pub(crate) fn slot_object_failures(&self) -> u64 {
        self.slot_object_failures
    }

    /// The attach-completion stamp, if the session reached its loop.
    pub(crate) fn attach_mono_ns(&self) -> Option<u64> {
        self.attach_mono_ns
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
        self.detach_wall_ms
    }

    /// The retained attach-complete instant for one slot, if it ever
    /// attached in this session (packet 6.13: per-provider evidence reads
    /// these, never the once-only session stamp).
    pub(crate) fn slot_attached_at(&self, slot: u32) -> Option<u64> {
        self.slot_attached_at.get(&slot).copied()
    }

    /// The first attach for one attach point over every slot that ever
    /// held it (a replaced probe keeps its first attach): the attach call's
    /// begin instant, when the clock read, and its completion stamp.
    pub(crate) fn key_first_attach(
        &self,
        key: crate::plan::AttachKey,
    ) -> Option<(Option<u64>, u64)> {
        self.key_first_attach.get(&key).copied()
    }

    #[allow(dead_code)] // Task 8 drives the Task 7 pause coordinator.
    pub(crate) fn arm_pause(&mut self) -> Result<()> {
        let key = self
            .pause_key
            .context("this session has no owned pause generation")?;
        let pid_filter: HashMap<_, u32, u64> =
            HashMap::try_from(self.ebpf.map("PID_FILTER").context("PID_FILTER map")?)?;
        let token = pid_filter
            .get(&key.tgid, 0)
            .context("reading back owned PID_FILTER generation token")?;
        if token == 0 || token != key.generation_token {
            bail!("PID_FILTER generation token changed; refusing to arm pause");
        }

        let mut pauses: HashMap<_, PauseKey, u64> =
            HashMap::try_from(self.ebpf.map_mut("PAUSE_PIDS").context("PAUSE_PIDS map")?)?;
        pauses.insert(key, PAUSE_ARMED, 0)?;
        let actual = match pauses.get(&key, 0) {
            Ok(actual) => actual,
            Err(error) => {
                let _ = pauses.remove(&key);
                return Err(error).context("reading back PAUSE_PIDS authorization");
            }
        };
        if let Err(error) = verify_arm_readback(actual) {
            pauses
                .remove(&key)
                .context("removing inexact PAUSE_PIDS authorization")?;
            return Err(error);
        }
        Ok(())
    }

    #[allow(dead_code)] // Task 8 drives the Task 7 pause coordinator.
    pub(crate) fn pause_state(&self) -> Result<Option<u64>> {
        let key = self
            .pause_key
            .context("this session has no owned pause generation")?;
        let pauses: HashMap<_, PauseKey, u64> =
            HashMap::try_from(self.ebpf.map("PAUSE_PIDS").context("PAUSE_PIDS map")?)?;
        match pauses.get(&key, 0) {
            Ok(state) => Ok(Some(state)),
            Err(MapError::KeyNotFound) => Ok(None),
            Err(error) => Err(error).context("reading PAUSE_PIDS authorization"),
        }
    }

    #[allow(dead_code)] // Task 8 drives the Task 7 pause coordinator.
    pub(crate) fn remove_pause(&mut self) -> Result<Option<u64>> {
        let key = self
            .pause_key
            .context("this session has no owned pause generation")?;
        let mut pauses: HashMap<_, PauseKey, u64> =
            HashMap::try_from(self.ebpf.map_mut("PAUSE_PIDS").context("PAUSE_PIDS map")?)?;
        let state = match pauses.get(&key, 0) {
            Ok(state) => Some(state),
            Err(MapError::KeyNotFound) => None,
            Err(error) => return Err(error).context("reading PAUSE_PIDS before removal"),
        };
        if state.is_some() {
            pauses
                .remove(&key)
                .context("removing PAUSE_PIDS authorization")?;
        }
        Ok(state)
    }
}

/// Classifies the `PAUSE_PIDS` value read back after an ARMED insert.
/// The insert overwrites unconditionally, so ARMED proves no hook fired
/// since, and REQUESTED proves a hook won this arm — the kernel only
/// exchanges ARMED for REQUESTED and never creates the key, so both
/// prove this arm is live. Anything else has no writer that produces
/// it. A won arm must keep its key: the hook already stopped the
/// child, and removing the REQUESTED would drop that stop with no
/// resume owed for it.
fn verify_arm_readback(actual: u64) -> Result<()> {
    if actual == PAUSE_ARMED || actual == PAUSE_REQUESTED {
        Ok(())
    } else {
        bail!("PAUSE_PIDS exact full-key readback differs from ARMED");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arm_readback_accepts_armed_and_won_requested() {
        assert!(verify_arm_readback(PAUSE_ARMED).is_ok());
        assert!(verify_arm_readback(PAUSE_REQUESTED).is_ok());
    }

    #[test]
    fn arm_readback_refuses_values_no_writer_produces() {
        for actual in [0, 3, 999, u64::MAX] {
            let error = verify_arm_readback(actual).unwrap_err();
            assert!(
                format!("{error:#}")
                    .contains("PAUSE_PIDS exact full-key readback differs from ARMED"),
                "actual {actual}"
            );
        }
    }
}
