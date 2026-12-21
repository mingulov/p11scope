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

        let mut cells =
            LivePauseCells::wrap(self.ebpf.map_mut("PAUSE_PIDS").context("PAUSE_PIDS map")?)?;
        arm_cell(&mut cells, &key)
    }

    #[allow(dead_code)] // Task 8 drives the Task 7 pause coordinator.
    pub(crate) fn pause_state(&self) -> Result<Option<u64>> {
        let key = self
            .pause_key
            .context("this session has no owned pause generation")?;
        let mut cells =
            LivePauseCellsRef::wrap(self.ebpf.map("PAUSE_PIDS").context("PAUSE_PIDS map")?)?;
        read_cell(&mut cells, &key)
    }

    #[allow(dead_code)] // Task 8 drives the Task 7 pause coordinator.
    pub(crate) fn remove_pause(&mut self) -> Result<Option<u64>> {
        let key = self
            .pause_key
            .context("this session has no owned pause generation")?;
        let mut cells =
            LivePauseCells::wrap(self.ebpf.map_mut("PAUSE_PIDS").context("PAUSE_PIDS map")?)?;
        remove_cell(&mut cells, &key)
    }
}

/// One `PAUSE_PIDS` cell's raw operations. The production adapters borrow
/// the live map; the test fake scripts kernel interleavings (a hook
/// compare-exchange between two operations) and map errors. Op order and
/// error mapping live in the sequence functions below, which both share.
trait PauseMapRead {
    fn cell_get(&mut self, key: &PauseKey) -> Result<u64, MapError>;
}

trait PauseMapWrite: PauseMapRead {
    fn cell_insert_armed(&mut self, key: &PauseKey) -> Result<(), MapError>;
    fn cell_remove(&mut self, key: &PauseKey) -> Result<(), MapError>;
}

struct LivePauseCells<'a> {
    cells: aya::maps::HashMap<&'a mut aya::maps::MapData, PauseKey, u64>,
}

impl<'a> LivePauseCells<'a> {
    fn wrap(map: &'a mut Map) -> Result<Self, MapError> {
        Ok(Self {
            cells: aya::maps::HashMap::try_from(map)?,
        })
    }
}

impl PauseMapRead for LivePauseCells<'_> {
    fn cell_get(&mut self, key: &PauseKey) -> Result<u64, MapError> {
        self.cells.get(key, 0)
    }
}

impl PauseMapWrite for LivePauseCells<'_> {
    fn cell_insert_armed(&mut self, key: &PauseKey) -> Result<(), MapError> {
        self.cells.insert(*key, PAUSE_ARMED, 0)
    }

    fn cell_remove(&mut self, key: &PauseKey) -> Result<(), MapError> {
        self.cells.remove(key)
    }
}

struct LivePauseCellsRef<'a> {
    cells: aya::maps::HashMap<&'a aya::maps::MapData, PauseKey, u64>,
}

impl<'a> LivePauseCellsRef<'a> {
    fn wrap(map: &'a Map) -> Result<Self, MapError> {
        Ok(Self {
            cells: aya::maps::HashMap::try_from(map)?,
        })
    }
}

impl PauseMapRead for LivePauseCellsRef<'_> {
    fn cell_get(&mut self, key: &PauseKey) -> Result<u64, MapError> {
        self.cells.get(key, 0)
    }
}

/// Inserts ARMED and verifies the cell holds this arm: ARMED proves no hook
/// fired since, REQUESTED proves a hook won it (kept: the hook already
/// stopped the child). Anything else is removed and refused.
fn arm_cell(maps: &mut impl PauseMapWrite, key: &PauseKey) -> Result<()> {
    maps.cell_insert_armed(key)?;
    let actual = match maps.cell_get(key) {
        Ok(actual) => actual,
        Err(MapError::KeyNotFound) => {
            let _ = maps.cell_remove(key);
            return Err(MapError::KeyNotFound)
                .context("PAUSE_PIDS authorization was absent after insert");
        }
        Err(error) => {
            let _ = maps.cell_remove(key);
            return Err(error).context("reading back PAUSE_PIDS authorization");
        }
    };
    if let Err(error) = verify_arm_readback(actual) {
        maps.cell_remove(key)
            .context("removing inexact PAUSE_PIDS authorization")?;
        return Err(error);
    }
    Ok(())
}

/// Reads one cell: a missing key is no authorization, anything else that
/// fails is a map error.
fn read_cell(maps: &mut impl PauseMapRead, key: &PauseKey) -> Result<Option<u64>> {
    match maps.cell_get(key) {
        Ok(state) => Ok(Some(state)),
        Err(MapError::KeyNotFound) => Ok(None),
        Err(error) => Err(error).context("reading PAUSE_PIDS authorization"),
    }
}

/// Removes one cell, reporting the value the lookup saw: the kernel may
/// exchange ARMED for REQUESTED between the lookup and the delete, so a
/// reported ARMED never proves no stop landed — the coordinator records
/// removal doubt for it.
fn remove_cell(maps: &mut impl PauseMapWrite, key: &PauseKey) -> Result<Option<u64>> {
    let state = match maps.cell_get(key) {
        Ok(state) => Some(state),
        Err(MapError::KeyNotFound) => None,
        Err(error) => return Err(error).context("reading PAUSE_PIDS before removal"),
    };
    if state.is_some() {
        maps.cell_remove(key)
            .context("removing PAUSE_PIDS authorization")?;
    }
    Ok(state)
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
    use std::collections::VecDeque;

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

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum CellOp {
        InsertArmed,
        Get,
        Remove,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum ScriptedCellError {
        Missing,
        Broken,
    }

    impl From<ScriptedCellError> for MapError {
        fn from(error: ScriptedCellError) -> Self {
            match error {
                ScriptedCellError::Missing => MapError::KeyNotFound,
                ScriptedCellError::Broken => {
                    MapError::IoError(std::io::Error::other("scripted cell failure"))
                }
            }
        }
    }

    /// One scripted `PAUSE_PIDS` cell: `cas_before` applies kernel
    /// compare-exchanges before the Nth op as `(op index, from, to)`, in
    /// ascending op order, so tests model exact hook interleavings.
    struct FakePauseCells {
        cell: Option<u64>,
        cas_before: VecDeque<(usize, u64, u64)>,
        get_errors: VecDeque<ScriptedCellError>,
        insert_errors: VecDeque<ScriptedCellError>,
        remove_errors: VecDeque<ScriptedCellError>,
        ops: Vec<CellOp>,
        hidden_wins: u64,
    }

    impl FakePauseCells {
        fn quiet(cell: Option<u64>) -> Self {
            Self {
                cell,
                cas_before: VecDeque::new(),
                get_errors: VecDeque::new(),
                insert_errors: VecDeque::new(),
                remove_errors: VecDeque::new(),
                ops: Vec::new(),
                hidden_wins: 0,
            }
        }

        fn apply_cas(&mut self) {
            while let Some(&(at, from, to)) = self.cas_before.front() {
                assert!(
                    self.ops.len() <= at,
                    "cas script targets past op {at} at op {}",
                    self.ops.len()
                );
                if self.ops.len() != at {
                    break;
                }
                self.cas_before.pop_front();
                if self.cell == Some(from) {
                    self.cell = Some(to);
                    if from == PAUSE_ARMED && to == PAUSE_REQUESTED {
                        self.hidden_wins += 1;
                    }
                }
            }
        }
    }

    impl PauseMapRead for FakePauseCells {
        fn cell_get(&mut self, _key: &PauseKey) -> Result<u64, MapError> {
            self.apply_cas();
            self.ops.push(CellOp::Get);
            if let Some(error) = self.get_errors.pop_front() {
                return Err(error.into());
            }
            self.cell.ok_or(MapError::KeyNotFound)
        }
    }

    impl PauseMapWrite for FakePauseCells {
        fn cell_insert_armed(&mut self, _key: &PauseKey) -> Result<(), MapError> {
            self.apply_cas();
            self.ops.push(CellOp::InsertArmed);
            if let Some(error) = self.insert_errors.pop_front() {
                return Err(error.into());
            }
            self.cell = Some(PAUSE_ARMED);
            Ok(())
        }

        fn cell_remove(&mut self, _key: &PauseKey) -> Result<(), MapError> {
            self.apply_cas();
            self.ops.push(CellOp::Remove);
            if let Some(error) = self.remove_errors.pop_front() {
                return Err(error.into());
            }
            self.cell = None;
            Ok(())
        }
    }

    fn cell_key() -> PauseKey {
        PauseKey {
            tgid: 41,
            pad: 0,
            generation_token: 9,
        }
    }

    #[test]
    fn arm_cell_quiet_insert_stays_armed() {
        let mut cells = FakePauseCells::quiet(None);

        arm_cell(&mut cells, &cell_key()).unwrap();

        assert_eq!(cells.cell, Some(PAUSE_ARMED));
        assert_eq!(cells.ops, [CellOp::InsertArmed, CellOp::Get]);
        assert_eq!(cells.hidden_wins, 0);
    }

    #[test]
    fn arm_cell_won_before_readback_keeps_requested() {
        let mut cells = FakePauseCells::quiet(None);
        cells
            .cas_before
            .push_back((1, PAUSE_ARMED, PAUSE_REQUESTED));

        arm_cell(&mut cells, &cell_key()).unwrap();

        assert_eq!(cells.cell, Some(PAUSE_REQUESTED));
        assert_eq!(cells.ops, [CellOp::InsertArmed, CellOp::Get]);
        assert_eq!(cells.hidden_wins, 1);
    }

    #[test]
    fn arm_cell_inexact_value_is_removed_and_refused() {
        let mut cells = FakePauseCells::quiet(None);
        cells.cas_before.push_back((1, PAUSE_ARMED, 999));

        let error = arm_cell(&mut cells, &cell_key()).unwrap_err();

        assert_eq!(
            format!("{error:#}"),
            "PAUSE_PIDS exact full-key readback differs from ARMED"
        );
        assert_eq!(cells.cell, None);
        assert_eq!(
            cells.ops,
            [CellOp::InsertArmed, CellOp::Get, CellOp::Remove]
        );
        assert_eq!(cells.hidden_wins, 0);
    }

    #[test]
    fn arm_cell_read_error_removes_and_reports() {
        let mut cells = FakePauseCells::quiet(None);
        cells.get_errors.push_back(ScriptedCellError::Broken);

        let error = arm_cell(&mut cells, &cell_key()).unwrap_err();

        assert!(
            format!("{error:#}").contains("reading back PAUSE_PIDS authorization"),
            "{error:#}"
        );
        assert_eq!(cells.cell, None);
        assert_eq!(
            cells.ops,
            [CellOp::InsertArmed, CellOp::Get, CellOp::Remove]
        );
    }

    #[test]
    fn arm_cell_missing_key_after_insert_is_reported() {
        let mut cells = FakePauseCells::quiet(None);
        cells.get_errors.push_back(ScriptedCellError::Missing);

        let error = arm_cell(&mut cells, &cell_key()).unwrap_err();

        assert!(
            format!("{error:#}").contains("PAUSE_PIDS authorization was absent after insert"),
            "{error:#}"
        );
        assert_eq!(cells.cell, None);
        assert_eq!(
            cells.ops,
            [CellOp::InsertArmed, CellOp::Get, CellOp::Remove]
        );
    }

    #[test]
    fn arm_cell_insert_error_reports_without_further_ops() {
        let mut cells = FakePauseCells::quiet(None);
        cells.insert_errors.push_back(ScriptedCellError::Broken);

        arm_cell(&mut cells, &cell_key()).unwrap_err();

        assert_eq!(cells.cell, None);
        assert_eq!(cells.ops, [CellOp::InsertArmed]);
    }

    #[test]
    fn remove_cell_quiet_returns_armed_and_deletes() {
        let mut cells = FakePauseCells::quiet(Some(PAUSE_ARMED));

        let removed = remove_cell(&mut cells, &cell_key()).unwrap();

        assert_eq!(removed, Some(PAUSE_ARMED));
        assert_eq!(cells.cell, None);
        assert_eq!(cells.ops, [CellOp::Get, CellOp::Remove]);
        assert_eq!(cells.hidden_wins, 0);
    }

    /// The map-layer race shape: a hook exchanges to REQUESTED between the
    /// lookup and the delete, so the removal reports the stale ARMED while
    /// deleting a won stop. The coordinator records removal doubt for
    /// exactly this report; the map layer cannot tell it apart.
    #[test]
    fn remove_cell_race_returns_stale_armed_and_hides_win() {
        let mut cells = FakePauseCells::quiet(Some(PAUSE_ARMED));
        cells
            .cas_before
            .push_back((1, PAUSE_ARMED, PAUSE_REQUESTED));

        let removed = remove_cell(&mut cells, &cell_key()).unwrap();

        assert_eq!(removed, Some(PAUSE_ARMED));
        assert_eq!(cells.cell, None);
        assert_eq!(cells.ops, [CellOp::Get, CellOp::Remove]);
        assert_eq!(cells.hidden_wins, 1);
    }

    #[test]
    fn remove_cell_absent_key_reports_none_without_delete() {
        let mut cells = FakePauseCells::quiet(None);

        let removed = remove_cell(&mut cells, &cell_key()).unwrap();

        assert_eq!(removed, None);
        assert_eq!(cells.cell, None);
        assert_eq!(cells.ops, [CellOp::Get]);
    }

    #[test]
    fn remove_cell_read_error_reports_without_delete() {
        let mut cells = FakePauseCells::quiet(Some(PAUSE_ARMED));
        cells.get_errors.push_back(ScriptedCellError::Broken);

        let error = remove_cell(&mut cells, &cell_key()).unwrap_err();

        assert!(
            format!("{error:#}").contains("reading PAUSE_PIDS before removal"),
            "{error:#}"
        );
        assert_eq!(cells.cell, Some(PAUSE_ARMED));
        assert_eq!(cells.ops, [CellOp::Get]);
    }

    #[test]
    fn remove_cell_delete_error_reports_and_keeps_state() {
        let mut cells = FakePauseCells::quiet(Some(PAUSE_ARMED));
        cells.remove_errors.push_back(ScriptedCellError::Broken);

        let error = remove_cell(&mut cells, &cell_key()).unwrap_err();

        assert!(
            format!("{error:#}").contains("removing PAUSE_PIDS authorization"),
            "{error:#}"
        );
        assert_eq!(cells.cell, Some(PAUSE_ARMED));
        assert_eq!(cells.ops, [CellOp::Get, CellOp::Remove]);
    }

    #[test]
    fn read_cell_reports_live_value() {
        let mut cells = FakePauseCells::quiet(Some(PAUSE_REQUESTED));

        let state = read_cell(&mut cells, &cell_key()).unwrap();

        assert_eq!(state, Some(PAUSE_REQUESTED));
        assert_eq!(cells.ops, [CellOp::Get]);
    }

    #[test]
    fn read_cell_absent_key_reports_none() {
        let mut cells = FakePauseCells::quiet(None);

        let state = read_cell(&mut cells, &cell_key()).unwrap();

        assert_eq!(state, None);
        assert_eq!(cells.ops, [CellOp::Get]);
    }

    #[test]
    fn read_cell_error_reports() {
        let mut cells = FakePauseCells::quiet(Some(PAUSE_ARMED));
        cells.get_errors.push_back(ScriptedCellError::Broken);

        let error = read_cell(&mut cells, &cell_key()).unwrap_err();

        assert!(
            format!("{error:#}").contains("reading PAUSE_PIDS authorization"),
            "{error:#}"
        );
        assert_eq!(cells.ops, [CellOp::Get]);
    }
}
