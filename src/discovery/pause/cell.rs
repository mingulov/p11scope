//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/pause.rs
//!
//! The pause authorization cell: the only userspace holder of the
//! `PAUSE_PIDS` map. One key names the owned child's generation. Userspace
//! inserts and deletes it; the kernel hook only ever exchanges ARMED for
//! REQUESTED, and that exchange is what stops the child.
//!
//! Callers never see a map value, only what it means. Only the pause owner
//! can arm or disarm: both take a [`PauseAuthority`].

use crate::attach::HooksQuiet;
use crate::bpf_maps::map_key;
use crate::discovery::engine::EngineSession;
use anyhow::Context as _;
use aya::maps::{HashMap, Map, MapData, MapError};
use p11scope_ebpf_common::{PAUSE_ARMED, PAUSE_REQUESTED, PauseKey};

/// The right to arm, disarm or resume. Only `discovery::pause` builds one.
pub(crate) struct PauseAuthority(());

impl PauseAuthority {
    pub(super) const fn new() -> Self {
        Self(())
    }
}

/// What one read of the authorization means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub(crate) enum Authorization {
    /// No key: no hook can stop the child.
    Absent,
    /// The key is live and no hook had won it at the read.
    Armed,
    /// A hook won the arm: it stopped the child, or its helper refused to.
    WonByHook,
    /// A value neither side writes.
    Unknown(u64),
}

impl Authorization {
    fn of(value: Option<u64>) -> Self {
        match value {
            None => Self::Absent,
            Some(PAUSE_ARMED) => Self::Armed,
            Some(PAUSE_REQUESTED) => Self::WonByHook,
            Some(other) => Self::Unknown(other),
        }
    }

    /// The reading a scripted map value gives.
    #[cfg(test)]
    pub(crate) fn of_scripted(value: Option<u64>) -> Self {
        Self::of(value)
    }
}

/// What became of one arm. The key was written in every case; an arm that
/// wrote nothing is an error instead.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub(crate) enum ArmOutcome {
    Armed,
    /// A hook won between the insert and the read-back: the ordinary start
    /// of a pause cycle, only early.
    WonByHook,
    /// The key was gone at the read-back.
    Absent,
    /// The read-back failed or found a value neither side writes. The key is
    /// left for the owner's remove-then-release path, because a hook may
    /// have won it.
    Unknown(String),
}

impl ArmOutcome {
    pub(crate) fn of(read: Result<Authorization, String>) -> Self {
        match read {
            Ok(Authorization::Armed) => Self::Armed,
            Ok(Authorization::WonByHook) => Self::WonByHook,
            Ok(Authorization::Absent) => Self::Absent,
            Ok(Authorization::Unknown(value)) => Self::Unknown(format!(
                "pause authorization read back unknown state {value}"
            )),
            Err(error) => Self::Unknown(error),
        }
    }
}

/// One finished removal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub(crate) struct Disarmed {
    /// What the last read before the delete saw.
    pub(crate) state: Authorization,
    /// The read saw ARMED while a hook could still run: a hook may have won
    /// between the read and the delete, and its stop went with the key.
    pub(crate) may_hide_win: bool,
}

impl Disarmed {
    pub(crate) fn of(state: Authorization, quiet: Option<&HooksQuiet>) -> Self {
        Self {
            state,
            may_hide_win: state == Authorization::Armed && quiet.is_none(),
        }
    }
}

/// The raw operations on the one key. Order and error meaning live in
/// [`PauseCell`], so the scripted map in tests runs the same sequences.
trait PauseMap {
    fn get(&self, key: &PauseKey) -> Result<u64, MapError>;
    fn insert_armed(&mut self, key: &PauseKey) -> Result<(), MapError>;
    fn remove(&mut self, key: &PauseKey) -> Result<(), MapError>;

    /// Waits until every hook that could have read the key has finished.
    /// False when that is not proven.
    fn wait_hooks_out(&mut self) -> bool {
        crate::attach::member_stop::rcu_grace_period()
    }
}

impl PauseMap for HashMap<MapData, PauseKey, u64> {
    fn get(&self, key: &PauseKey) -> Result<u64, MapError> {
        HashMap::get(self, key, 0)
    }

    fn insert_armed(&mut self, key: &PauseKey) -> Result<(), MapError> {
        self.insert(*key, PAUSE_ARMED, 0)
    }

    fn remove(&mut self, key: &PauseKey) -> Result<(), MapError> {
        HashMap::remove(self, key)
    }
}

/// The one key that lets a hook stop the owned child. The session loads its
/// map and gives it away once; the coordinator that arms it holds it.
///
/// Dropping it removes a key that is still written, whoever holds it and
/// however the run ends, so no hook can stop the child after its holder is
/// gone. The holder must therefore go before the child is resumed for the
/// last time (see `run`'s `Owned`).
pub(crate) struct PauseCell {
    map: Option<Box<dyn PauseMap + Send + Sync>>,
    key: Option<PauseKey>,
    /// A key was written, or may have been, and is not known to be gone.
    issued: bool,
    /// A hook may have used a key of this cell and not have finished yet: its
    /// stop can still come. Only a wait after the removal, or the proof that
    /// no hook runs, settles it.
    wait_owed: bool,
    #[cfg(test)]
    map_id: Option<u32>,
}

/// A map without a key, for sessions that only script their records.
#[cfg(test)]
impl Default for PauseCell {
    fn default() -> Self {
        Self {
            map: Some(Box::new(None)),
            key: Some(PauseKey {
                tgid: 1,
                pad: 0,
                generation_token: 1,
            }),
            issued: false,
            wait_owed: false,
            map_id: None,
        }
    }
}

/// A key whose removal runs `0` first: a hook that used it a moment before.
#[cfg(test)]
struct WonAtRemoval(Box<dyn Fn() + Send + Sync>);

#[cfg(test)]
impl PauseMap for WonAtRemoval {
    fn get(&self, _: &PauseKey) -> Result<u64, MapError> {
        Ok(PAUSE_ARMED)
    }

    fn insert_armed(&mut self, _: &PauseKey) -> Result<(), MapError> {
        Ok(())
    }

    fn remove(&mut self, _: &PauseKey) -> Result<(), MapError> {
        (self.0)();
        Ok(())
    }
}

#[cfg(test)]
impl HeldCell {
    /// An armed cell; `at_removal` runs when its key is removed.
    pub(crate) fn armed_for_test(at_removal: impl Fn() + Send + Sync + 'static) -> Self {
        Self(Some(PauseCell {
            map: Some(Box::new(WonAtRemoval(Box::new(at_removal)))),
            issued: true,
            wait_owed: true,
            ..PauseCell::default()
        }))
    }
}

#[cfg(test)]
impl PauseMap for Option<u64> {
    fn get(&self, _: &PauseKey) -> Result<u64, MapError> {
        self.ok_or(MapError::KeyNotFound)
    }

    fn insert_armed(&mut self, _: &PauseKey) -> Result<(), MapError> {
        *self = Some(PAUSE_ARMED);
        Ok(())
    }

    fn remove(&mut self, _: &PauseKey) -> Result<(), MapError> {
        self.take().map(drop).ok_or(MapError::KeyNotFound)
    }
}

impl PauseCell {
    /// Takes the map out of the loaded object, so no other code can reach it
    /// by name. The loaded programs keep their own reference.
    pub(crate) fn take(
        ebpf: &mut crate::bpf_maps::Ebpf,
        key: Option<PauseKey>,
    ) -> anyhow::Result<Self> {
        let map: Option<Map> = ebpf.take_map(map_key!("PAUSE_PIDS"));
        #[cfg(test)]
        let map_id = match &map {
            Some(Map::HashMap(data)) => Some(data.info()?.id()),
            _ => None,
        };
        let map = match map {
            Some(map) => {
                let map = HashMap::<_, PauseKey, u64>::try_from(map).context("PAUSE_PIDS map")?;
                Some(Box::new(map) as Box<dyn PauseMap + Send + Sync>)
            }
            None => None,
        };
        Ok(Self {
            map,
            key,
            issued: false,
            wait_owed: false,
            #[cfg(test)]
            map_id,
        })
    }

    /// The kernel's ID of the map this cell holds open, for tests that count
    /// what a session owns: it is no longer among the loaded object's maps.
    #[cfg(test)]
    pub(crate) fn map_id(&self) -> Option<u32> {
        self.map_id
    }

    /// The owned child this cell can pause, if any.
    pub(crate) fn owned_tgid(&self) -> Option<u32> {
        self.key.map(|key| key.tgid)
    }

    fn bound(&mut self) -> Result<(&mut (dyn PauseMap + Send + Sync), PauseKey), String> {
        let key = self.key.ok_or(NO_GENERATION)?;
        let map = self.map.as_deref_mut().ok_or(NO_MAP)?;
        Ok((map, key))
    }

    /// Writes the key and reads it back. `filter_token` is the child's
    /// generation as the kernel's PID filter holds it now: a changed one
    /// refuses, and nothing is written. An error means nothing was written.
    pub(super) fn arm(
        &mut self,
        _: &PauseAuthority,
        filter_token: u64,
    ) -> Result<ArmOutcome, String> {
        let (map, key) = self.bound()?;
        if filter_token == 0 || filter_token != key.generation_token {
            return Err("PID_FILTER generation token changed; refusing to arm pause".into());
        }
        map.insert_armed(&key)
            .map_err(|error| describe("writing PAUSE_PIDS authorization", &error))?;
        self.issued = true;
        self.wait_owed = true;
        let (map, key) = self.bound()?;
        #[cfg(test)]
        race::hold_until_won(race::Point::Rearm, || map.get(&key));
        let outcome = ArmOutcome::of(read(map, &key));
        #[cfg(test)]
        if race::loses_key() {
            race::key_lost(map.remove(&key).is_ok());
        }
        Ok(outcome)
    }

    pub(super) fn state(&self) -> Result<Authorization, String> {
        let key = self.key.ok_or(NO_GENERATION)?;
        read(self.map.as_deref().ok_or(NO_MAP)?, &key)
    }

    /// Reads the key, then deletes it. No call does both at once, so an
    /// ARMED read proves nothing about the instant of the delete unless
    /// `quiet` proves that no hook can run.
    pub(super) fn disarm(
        &mut self,
        _: &PauseAuthority,
        quiet: Option<HooksQuiet>,
    ) -> Result<Disarmed, String> {
        let (map, key) = self.bound()?;
        let state = read(map, &key)?;
        if state != Authorization::Absent {
            #[cfg(test)]
            if state == Authorization::Armed {
                race::hold_until_won(race::Point::Removal, || map.get(&key));
            }
            map.remove(&key)
                .map_err(|error| describe("removing PAUSE_PIDS authorization", &error))?;
        }
        self.issued = false;
        if quiet.is_some() {
            self.wait_owed = false;
        }
        Ok(Disarmed::of(state, quiet.as_ref()))
    }

    /// Waits for every hook that could have read the key. While the key is
    /// still written the next hook can win it, so only a wait after the
    /// removal settles anything.
    fn wait_hooks_out(&mut self) -> bool {
        let out = match self.map.as_deref_mut() {
            Some(map) => map.wait_hooks_out(),
            None => crate::attach::member_stop::rcu_grace_period(),
        };
        if out && !self.issued {
            self.wait_owed = false;
        }
        out
    }
}

/// The coordinator's place for the cell. It is empty until the first arm
/// takes the cell from the session. An empty place proves that no key was
/// ever written: only the holder can write one.
#[derive(Default)]
pub(crate) struct HeldCell(Option<PauseCell>);

impl HeldCell {
    /// The held cell, taken from `session` when this is the first arm.
    pub(super) fn taken_from(
        &mut self,
        session: &mut dyn EngineSession,
    ) -> anyhow::Result<&mut PauseCell> {
        let cell = match self.0.take() {
            Some(cell) => cell,
            None => session.take_pause_cell()?,
        };
        Ok(self.0.insert(cell))
    }

    pub(super) fn state(&self) -> Result<Authorization, String> {
        self.0
            .as_ref()
            .map_or(Ok(Authorization::Absent), PauseCell::state)
    }

    pub(super) fn disarm(
        &mut self,
        authority: &PauseAuthority,
        quiet: Option<HooksQuiet>,
    ) -> Result<Disarmed, String> {
        match &mut self.0 {
            Some(cell) => cell.disarm(authority, quiet),
            None => Ok(Disarmed::of(Authorization::Absent, quiet.as_ref())),
        }
    }

    pub(super) fn wait_hooks_out(&mut self) -> bool {
        match &mut self.0 {
            Some(cell) => cell.wait_hooks_out(),
            None => crate::attach::member_stop::rcu_grace_period(),
        }
    }
}

impl Drop for PauseCell {
    /// The last way out, for an end that did not clean up: an error that
    /// skipped the cleanup, a cleanup that failed, or a panic. A hook that
    /// used the key just before asks for its stop before it finishes, so the
    /// wait lets that stop land before the child is resumed. It is also due
    /// when the key is gone but the wait after its removal failed.
    fn drop(&mut self) {
        if self.issued
            && let Ok((map, key)) = self.bound()
        {
            let removed = map.remove(&key);
            if let Err(error) = removed
                && !matches!(error, MapError::KeyNotFound)
            {
                let _ = crate::sink::try_stderr_line(&format!(
                    "p11scope: {}",
                    describe("removing PAUSE_PIDS authorization", &error)
                ));
            }
        }
        self.issued = false;
        if self.wait_owed && !self.wait_hooks_out() {
            let _ = crate::sink::try_stderr_line(&may_stay_stopped(self.owned_tgid()));
        }
    }
}

/// Tells the user which process to resume when nobody else will.
fn may_stay_stopped(pid: Option<u32>) -> String {
    let Some(pid) = pid else {
        return "p11scope: could not wait for a hook that may still stop the started process"
            .into();
    };
    format!(
        "p11scope: could not wait for a hook that may still stop process {pid}; \
         if it stays stopped, run: kill -CONT {pid}"
    )
}

const NO_GENERATION: &str = "this session has no owned pause generation";
const NO_MAP: &str = "PAUSE_PIDS map is absent";

fn read(map: &(dyn PauseMap + Send + Sync), key: &PauseKey) -> Result<Authorization, String> {
    match map.get(key) {
        Ok(value) => Ok(Authorization::of(Some(value))),
        Err(MapError::KeyNotFound) => Ok(Authorization::of(None)),
        Err(error) => Err(describe("reading PAUSE_PIDS authorization", &error)),
    }
}

fn describe(step: &str, error: &MapError) -> String {
    use std::fmt::Write as _;
    let mut text = format!("{step}: {error}");
    let mut source = std::error::Error::source(error);
    while let Some(cause) = source {
        let _ = write!(text, ": {cause}");
        source = cause.source();
    }
    text
}

/// Holds one map step of a live capture open until a real hook has won the
/// key, so a root test meets each of the two races every time.
#[cfg(test)]
pub(super) mod race {
    use super::{MapError, PAUSE_REQUESTED};
    use std::cell::Cell;
    use std::time::{Duration, Instant};

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Point {
        /// Between a re-arm's insert and its read-back.
        Rearm,
        /// Between a removal's ARMED read and its delete.
        Removal,
        /// The key vanishes from the map right after it was armed.
        Lost,
        /// The first record is read too late for its pause cycle.
        Late,
        /// [`Self::Late`], and then the hook is attached again only after the
        /// child loaded its library.
        LateHook,
    }

    thread_local! {
        static HOLD: Cell<Option<Point>> = const { Cell::new(None) };
        static REARMING: Cell<bool> = const { Cell::new(false) };
        static WINS: Cell<u32> = const { Cell::new(0) };
        static HOOK_WAITS: Cell<bool> = const { Cell::new(false) };
    }

    /// Holds the next pass of `point` on this thread.
    pub(crate) fn hold(point: Point) {
        WINS.set(0);
        HOLD.set(Some(point));
    }

    pub(crate) fn loses_key() -> bool {
        HOLD.get() == Some(Point::Lost)
    }

    pub(super) fn key_lost(lost: bool) {
        if lost {
            HOLD.set(None);
            eprintln!(
                "PAUSE_KEY lost at {} ms",
                crate::clock::monotonic_ns().unwrap_or(0) / 1_000_000
            );
        }
    }

    /// Lets the pause cycle of the record just read run out, once.
    pub(crate) fn outlast_cycle() {
        let after = match HOLD.get() {
            Some(Point::Late) => false,
            Some(Point::LateHook) => true,
            _ => return,
        };
        HOLD.set(None);
        HOOK_WAITS.set(after);
        std::thread::sleep(Duration::from_nanos(super::super::CYCLE_NS * 2));
    }

    pub(crate) fn outlast_load() {
        if HOOK_WAITS.replace(false) {
            std::thread::sleep(Duration::from_millis(2500));
        }
    }

    pub(crate) fn hook_waits() -> bool {
        HOOK_WAITS.get()
    }

    pub(crate) fn is_held() -> bool {
        HOLD.get().is_some()
    }

    /// Hooks that won inside a held step.
    pub(crate) fn wins() -> u32 {
        WINS.get()
    }

    /// Whether a removal is still to be raced: the coordinator then fails one
    /// idle armed pass, which is what removes a live ARMED key.
    pub(crate) fn wants_removal() -> bool {
        HOLD.get() == Some(Point::Removal)
    }

    /// The next arm is a re-arm: its child runs, so a hook can win it.
    pub(crate) fn note_rearm(rearming: bool) {
        REARMING.set(rearming);
    }

    pub(super) fn hold_until_won(point: Point, read: impl Fn() -> Result<u64, MapError>) {
        if HOLD.get() != Some(point) || (point == Point::Rearm && !REARMING.replace(false)) {
            return;
        }
        HOLD.set(None);
        let end = Instant::now() + Duration::from_secs(10);
        while Instant::now() < end {
            if matches!(read(), Ok(PAUSE_REQUESTED)) {
                WINS.set(WINS.get() + 1);
                return;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

#[cfg(test)]
#[path = "cell_tests.rs"]
mod tests;
