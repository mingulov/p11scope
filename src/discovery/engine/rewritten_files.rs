//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Provider files whose bytes changed during the capture: when each is read
//! and hooked again. The old hooks have to be off first, and a file that is
//! written again and again waits longer every time.

use super::*;

pub(super) const SECOND: u64 = 1_000_000_000;
/// The longest pause before a file is read again. One that stays unchanged
/// this long after its last reading starts over.
pub(super) const LONGEST_PAUSE: u64 = 60 * SECOND;
/// Readings without a pause: a rewrite seen first when hooks were due takes
/// one to learn the new state and one more after the old pin was refused.
const PROMPT_READINGS: u32 = 2;
/// The kernel lets go of hooks within milliseconds.
const FIRST_LOOK: u64 = 20_000_000;

/// One second, doubled once for every time it did not help, up to the longest
/// pause.
pub(super) fn doubled_pause(doublings: u32) -> u64 {
    (SECOND << doublings.min(6)).min(LONGEST_PAUSE)
}

pub(super) fn pause_after(readings: u32) -> u64 {
    match readings.checked_sub(PROMPT_READINGS) {
        None => 0,
        Some(late) => doubled_pause(late),
    }
}

/// For all maps that one tick reads to see who still has a file.
#[cfg(not(test))]
const MAPS_TIME: std::time::Duration = std::time::Duration::from_millis(100);
const MAPS_LIMIT: usize = 4 * 1024 * 1024;

#[derive(Debug, Default)]
pub(in crate::discovery::engine) struct RewrittenFile {
    /// When it is read the next time; `None` when it has hooks in its new
    /// bytes, or no process has it any more.
    due: Option<u64>,
    /// It was read since it changed. That is tried again until it has hooks.
    asked: bool,
    /// The two states are proved to be one file. Without that, a refused file
    /// is not let in again.
    proved: bool,
    /// The changes that were read last, less than [`LONGEST_PAUSE`] apart.
    readings: u32,
    /// Readings of the present change that brought no hooks yet.
    retries: u32,
    /// Looks at its old hooks that were not off yet.
    looks: u32,
    read_at: u64,
    /// The processes that have it.
    views: BTreeSet<ProcessViewId>,
    /// What was hooked in the old bytes.
    slots: BTreeSet<u32>,
    objects: BTreeSet<PinnedObjectId>,
    modules: BTreeSet<plan::ModuleId>,
    /// All modules of the old bytes, also those that got no hook.
    known: BTreeSet<plan::ModuleId>,
}

impl RewrittenFile {
    /// How long a change seen now has to wait.
    fn pause(&mut self, now: u64) -> u64 {
        if now.saturating_sub(self.read_at) >= LONGEST_PAUSE {
            self.readings = 0;
        }
        pause_after(self.readings)
    }

    /// Its change was noticed and it was not read since.
    fn waits(&self) -> bool {
        self.due.is_some() && !self.asked
    }

    fn was_read(&mut self, now: u64) {
        if self.asked {
            self.retries = self.retries.saturating_add(1);
        } else {
            self.readings = self.readings.saturating_add(1);
            self.retries = 0;
            self.read_at = now;
            self.asked = true;
        }
        let pause = pause_after(PROMPT_READINGS.saturating_add(self.retries));
        self.due = Some(now.saturating_add(pause));
    }

    /// Its old hooks are still on. Some never go, so it is looked at ever more
    /// rarely.
    fn waits_for_hooks(&mut self, now: u64) {
        let pause = (FIRST_LOOK << self.looks.min(12)).min(LONGEST_PAUSE);
        self.looks = self.looks.saturating_add(1);
        self.due = Some(now.saturating_add(pause));
    }

    /// Nothing more is owed for it.
    fn ends(&mut self) {
        self.due = None;
        self.asked = false;
        self.proved = false;
        self.views.clear();
    }
}

/// When the readings of maps that start now give up.
pub(in crate::discovery::engine) fn maps_deadline() -> std::time::Instant {
    #[cfg(not(test))]
    let time = MAPS_TIME;
    #[cfg(test)]
    let time = maps_time::of_this_test();
    crate::clock::now() + time
}

/// In a test [`MAPS_TIME`] does not run out: on a busy machine one look would
/// fail now and then, and hooks that the test expects to go would stay. A test
/// of the limit sets it.
#[cfg(test)]
pub(in crate::discovery::engine) mod maps_time {
    use std::{cell::Cell, time::Duration};

    thread_local! {
        static TIME: Cell<Duration> = const { Cell::new(Duration::from_secs(3600)) };
    }

    pub(in crate::discovery::engine) fn of_this_test() -> Duration {
        TIME.get()
    }

    pub(in crate::discovery::engine) fn set(time: Duration) {
        TIME.set(time);
    }
}

/// Whether the process maps the file; `None` when its maps cannot be read
/// before the deadline.
pub(in crate::discovery::engine) fn pin_maps(
    pin: &PidPin,
    key: ObjectKey,
    deadline: std::time::Instant,
) -> Option<bool> {
    let maps = read_maps_of(pin, deadline)?;
    Some(
        maps.iter()
            .any(|map| map.device == key.device && map.inode == key.inode),
    )
}

/// The maps of a process; `None` when they cannot be read before the deadline.
pub(in crate::discovery::engine) fn read_maps_of(
    pin: &PidPin,
    deadline: std::time::Instant,
) -> Option<Vec<MapEntry>> {
    let proc = pin.open_proc_dir().ok()?;
    let maps = proc.read_maps(deadline, MAPS_LIMIT).ok()?;
    scopekit_procfs::maps::parse_maps(&maps).ok()
}

/// The hooks that are left in the old bytes of a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OldHooks {
    Off,
    /// They are being taken off, or could not be.
    Function,
    /// Only the hooks that follow the loader of a process.
    Loader(Vec<LoaderContextId>),
}

owned_state! {
    pub(in crate::discovery::engine) struct RewrittenFiles {
        files: BTreeMap<ObjectKey, RewrittenFile>,
    }
}

impl RewrittenFiles {
    pub(in crate::discovery::engine) fn empty() -> Self {
        Self {
            files: BTreeMap::new(),
        }
    }

    /// When `key` is read the next time, if at all.
    #[cfg(test)]
    pub(in crate::discovery::engine) fn next_reading(&self, key: ObjectKey) -> Option<u64> {
        self.files.get(&key).and_then(|file| file.due)
    }

    /// Makes the last reading of `key` one of long ago.
    #[cfg(test)]
    pub(in crate::discovery::engine) fn age_for_test(&mut self, key: ObjectKey) {
        if let Some(file) = self.files.get_mut(&key) {
            file.read_at = file.read_at.saturating_sub(LONGEST_PAUSE);
        }
    }

    #[cfg(test)]
    pub(in crate::discovery::engine) fn is_empty_for_test(&self) -> bool {
        self.files.is_empty()
    }

    #[cfg(test)]
    pub(in crate::discovery::engine) fn readings(&self, key: ObjectKey) -> u32 {
        self.files
            .get(&key)
            .map_or(0, |file| file.readings + file.retries)
    }

    #[cfg(test)]
    pub(in crate::discovery::engine) fn users(&self, key: ObjectKey) -> BTreeSet<ProcessViewId> {
        self.files[&key].views.clone()
    }

    /// The keys among `keys` that wait to be read again and are proved to be
    /// one file.
    pub(in crate::discovery::engine) fn waiting_among(
        &self,
        keys: &BTreeSet<ObjectKey>,
    ) -> Vec<ObjectKey> {
        let known = |key: &&ObjectKey| {
            let file = self.files.get(key);
            file.is_some_and(|file| file.waits() && file.proved)
        };
        keys.iter().filter(known).copied().collect()
    }

    /// `key` changed. Returns how long it waits before it is read again, or
    /// `None` when it waits already.
    fn note(&mut self, key: ObjectKey, now: u64) -> Option<u64> {
        let file = self.files.entry(key).or_default();
        if file.waits() {
            return None;
        }
        let pause = file.pause(now);
        file.due = Some(now.saturating_add(pause));
        file.asked = false;
        file.looks = 0;
        Some(pause)
    }

    /// A file that changed before it got hooks may be read again right away,
    /// and then that counts as a reading.
    pub(in crate::discovery::engine) fn reads_at_once(
        &mut self,
        key: ObjectKey,
        views: &BTreeSet<ProcessViewId>,
    ) -> bool {
        let Some(now) = crate::attach::monotonic_ns() else {
            return true;
        };
        let file = self.files.entry(key).or_default();
        let at_once = !file.waits() && file.pause(now) == 0;
        if at_once {
            file.views.extend(views);
            file.asked = false;
            file.was_read(now);
        }
        at_once
    }
}

/// Whether the row is of this file or has a function in it.
#[expect(
    clippy::disallowed_fields,
    reason = "a staged file is known by its number, and are_apart tells a copy from it"
)]
pub(super) fn has_file(row: &ScannedModule, key: ObjectKey) -> bool {
    let mut entries = row.tables.iter().flat_map(|table| &table.entries);
    row.key == key || entries.any(|entry| entry.object == key)
}

impl Engine {
    /// Remembers the files that `pins` proves to be rewritten, with the
    /// processes among `rows` that have them.
    pub(in crate::discovery::engine) fn note_rewritten_files(
        &mut self,
        pins: &PinnedObjects,
        rows: &[ScannedModule],
    ) {
        for (key, old) in pins.rewritten().clone() {
            let has_it = |row: &&ScannedModule| has_file(row, key);
            let views = rows.iter().filter(has_it).map(|row| row.view).collect();
            self.read_later(key, views);
            let committed = self.committed_objects(key);
            let file = self.rewritten_files.files.entry(key).or_default();
            file.proved |= file.waits();
            file.objects.extend(old.intersection(&committed));
        }
    }

    /// The objects that hooks in the file `key` can have. An object that only
    /// a refused candidate knew may be given to another file later.
    fn committed_objects(&self, key: ObjectKey) -> BTreeSet<PinnedObjectId> {
        let pins = self.publish.pinned();
        let mut objects = pins.objects_under(key);
        objects.extend(pins.rewritten().get(&key).into_iter().flatten());
        objects
    }

    /// Lets the next free turn of `key` read it again.
    pub(in crate::discovery::engine) fn read_later(
        &mut self,
        key: ObjectKey,
        views: BTreeSet<ProcessViewId>,
    ) {
        let Some(now) = crate::attach::monotonic_ns() else {
            return;
        };
        let pause = self.rewritten_files.note(key, now);
        let mut old = self.committed_objects(key);
        let rows = self.publish.modules().iter();
        let users = rows.filter(|row| has_file(&row.scanned, key));
        let known = self.publish.known_as_modules(&old);
        let file = self.rewritten_files.files.entry(key).or_default();
        file.known.extend(known);
        file.views.extend(views);
        file.views.extend(users.map(|row| row.scanned.view));
        for slot in &self.publish.plan().slots {
            if old.contains(&slot.object) {
                file.slots.insert(slot.index);
                file.modules.extend(&slot.module_ids);
            }
        }
        file.objects.append(&mut old);
        if pause.is_some_and(|pause| pause > 0) {
            self.mark_partial(
                crate::render::REWRITTEN_FILE_SUBJECT,
                crate::report_reasons::REWRITTEN_FILE_PAUSE_REASON,
            );
        }
    }

    /// Takes the hooks out of the files that have other bytes now: those that
    /// the regular check of the pins saw, and those that file learning refused
    /// without a candidate. The offsets are of the old bytes, so no pause
    /// applies to this. Until their bytes are read, the hooks stay.
    pub(in crate::discovery::engine) fn take_hooks_off_rewritten_files(&mut self) {
        let mut changed = self.files_with_other_bytes();
        for key in &changed {
            self.read_later(*key, BTreeSet::new());
            // The file held open here has the new bytes, so it is one file.
            if let Some(file) = self.rewritten_files.files.get_mut(key) {
                file.proved = true;
            }
        }
        let unknown = |key: &&ObjectKey| {
            let file = self.rewritten_files.files.get(key);
            file.is_none_or(|file| !file.waits() || !file.proved)
        };
        let refused = self.publish.pinned().rewritten().keys();
        let refused: Vec<_> = refused.filter(unknown).copied().collect();
        if !refused.is_empty() {
            let modules = self.publish.modules().iter();
            let rows: Vec<_> = modules.map(|module| module.scanned.clone()).collect();
            let pins = self.publish.pinned().clone();
            self.note_rewritten_files(&pins, &rows);
            changed.extend(refused);
        }
        self.retire.note_rejected(changed);
        if self
            .files_in_doubt()
            .values()
            .any(|it| *it == FileAnswer::Unreadable)
        {
            // Once: a row of every frame would make every frame a full one.
            self.publish.file_exact_skip(Skipped {
                subject: crate::render::REWRITTEN_FILE_SUBJECT.into(),
                reason: crate::report_reasons::UNREAD_FILE_REASON.into(),
            });
        }
    }

    /// The same with `--module-only`. Nothing is scanned there, so a listed
    /// file whose old hooks are off gives up its pin, and the passes that ask
    /// for listed files without hooks read and hook its new bytes. Until then
    /// the report says that its calls are not counted.
    pub(in crate::discovery::engine) fn leave_rewritten_files(
        &mut self,
        session: &mut dyn EngineSession,
    ) -> bool {
        self.take_hooks_off_rewritten_files();
        let mut changed = false;
        if !self.retire.rejected_keys().is_empty() {
            let mut views = PendingViewRetirements::new();
            let outcome = self.replay_pending_conservative(session, &mut false, &mut views);
            changed = outcome.changed;
            if !self.retire.rejected_keys().is_empty() {
                return changed;
            }
            self.publish.leave_rewritten();
            self.mark_partial(
                crate::render::REWRITTEN_FILE_SUBJECT,
                crate::report_reasons::REWRITTEN_FILE_LEFT_REASON,
            );
        }
        if let Some(now) = crate::attach::monotonic_ns() {
            self.give_up_rewritten_files(session, now);
        }
        changed
    }

    /// The pins of the rewritten files whose turn it is and whose old hooks
    /// are off. What is known of how often each was written stays.
    fn give_up_rewritten_files(&mut self, session: &dyn EngineSession, now: u64) {
        self.rewritten_files.files.retain(|_, file| {
            file.due.is_some() || now.saturating_sub(file.read_at) < LONGEST_PAUSE
        });
        let keys: Vec<ObjectKey> = self.rewritten_files.files.keys().copied().collect();
        for key in keys {
            let file = &self.rewritten_files.files[&key];
            // A file that is written again and again waits longer.
            if file.due.is_none_or(|due| due > now) {
                continue;
            }
            // Hooks that follow a loader count nothing of the file, and their
            // records are dropped here.
            if session.old_hooks(&file.slots, &file.objects) == OldHooks::Function {
                if let Some(file) = self.rewritten_files.files.get_mut(&key) {
                    file.waits_for_hooks(now);
                }
                continue;
            }
            self.learn.forget_run_modules_of(key);
            self.inputs.release_staged(key);
            self.publish.admit_rewritten(key);
            if let Some(file) = self.rewritten_files.files.get_mut(&key) {
                self.publish.note_replaced(std::mem::take(&mut file.known));
                file.was_read(now);
                file.ends();
                file.slots.clear();
                file.objects.clear();
                file.modules.clear();
            }
        }
    }

    /// Takes back the row that says rewritten files are not counted, once no
    /// file waits and each one that was given up has hooks again.
    pub(in crate::discovery::engine) fn withdraw_the_left_row(&mut self) {
        if (self.rewritten_files.files.values()).any(|file| file.due.is_some()) {
            return;
        }
        let plan = self.publish.plan();
        let hooked = |path: &std::path::Path| {
            let mut modules = plan.modules.iter();
            modules.any(|module| {
                std::path::Path::new(&module.path) == path
                    && plan.slots.iter().any(|slot| {
                        plan.is_active(slot.index) && slot.module_ids.contains(&module.id)
                    })
            })
        };
        if self.inputs.released_are_hooked(hooked) {
            self.withdraw_gap(&Skipped {
                subject: crate::render::REWRITTEN_FILE_SUBJECT.into(),
                reason: crate::report_reasons::REWRITTEN_FILE_LEFT_REASON.into(),
            });
        }
    }

    /// The files whose hooks may be in other bytes.
    fn files_in_doubt(&self) -> BTreeMap<ObjectKey, FileAnswer> {
        let plan = self.publish.plan();
        self.publish.pinned().hooks_in_doubt(|object| {
            let mut slots = plan.slots.iter();
            slots.any(|slot| slot.object == object && plan.is_active(slot.index))
        })
    }

    /// Those whose hooks nobody takes off yet.
    fn files_with_other_bytes(&self) -> BTreeSet<ObjectKey> {
        let mut files = self.files_in_doubt();
        files.retain(|key, answer| {
            hooks_leave(*answer, Hooks::Count) && !self.retire.rejected_keys().contains(key)
        });
        files.into_keys().collect()
    }

    /// The last look at the files, until `deadline`. Hooks are not changed any
    /// more, so what they can have counted wrong gets a row.
    pub(crate) fn check_files_at_end(
        &mut self,
        deadline: std::time::Instant,
    ) -> Result<bool, String> {
        let answer = self.publish.pinned().check_unchanged_by(deadline);
        let rows: BTreeSet<_> = self
            .files_in_doubt()
            .values()
            .map(|answer| match answer {
                FileAnswer::Changed => crate::report_reasons::REWRITTEN_FILE_REASON,
                _ => crate::report_reasons::UNREAD_FILE_REASON,
            })
            .collect();
        for row in rows {
            self.mark_partial(crate::render::REWRITTEN_FILE_SUBJECT, row);
        }
        answer
    }

    /// Whether a rewritten file, or a copy that waits, needs the next tick, also
    /// when nothing else does. Its old hooks count calls in the new bytes as long as they are on.
    pub(in crate::discovery::engine) fn a_rewritten_file_is_due(&self) -> bool {
        let mut files = self.rewritten_files.files.values();
        let now = crate::attach::monotonic_ns();
        files.any(|file| file.due.is_some() && file.due <= now)
            || self.waiting_copies.are_due(now)
            || !self.files_with_other_bytes().is_empty()
    }

    /// Whether the bytes that `key` has now are hooked.
    fn has_hooks_in_its_new_bytes(&self, key: ObjectKey) -> bool {
        let (plan, pins) = (self.publish.plan(), self.publish.pinned());
        let mut hooked = pins.objects_under(key);
        hooked.retain(|object| {
            let mut slots = plan.slots.iter();
            slots.any(|slot| slot.object == *object && plan.is_active(slot.index))
        });
        !hooked.is_empty()
            && !pins.rejects(key)
            && pins
                .changed_among(hooked)
                .is_ok_and(|changed| changed.is_empty())
    }

    /// Those of `users` that still map the file. One whose maps cannot be read
    /// before the deadline counts as if it did.
    pub(in crate::discovery::engine) fn users_left(
        &self,
        users: &BTreeSet<ProcessViewId>,
        key: ObjectKey,
        deadline: std::time::Instant,
    ) -> BTreeSet<ProcessViewId> {
        let views = self.view_table.views().iter();
        views
            .filter(|view| users.contains(&view.id()) && view.still_the_same())
            .filter(|view| pin_maps(view.retained_pin(), key, deadline).unwrap_or(true))
            .map(ProcessView::id)
            .collect()
    }

    /// Reads the rewritten files again whose turn it is. The scan of their
    /// processes is the new proof. While it brings no hooks, because the file
    /// is only half written or has no finished table, it is made again.
    pub(in crate::discovery::engine) fn read_rewritten_files(
        &mut self,
        session: &dyn EngineSession,
        pending_views: &mut PendingViewRetirements,
        now: Option<u64>,
    ) {
        let Some(now) = now.filter(|_| !self.rewritten_files.files.is_empty()) else {
            return;
        };
        self.rewritten_files.files.retain(|_, file| {
            file.due.is_some()
                || !file.modules.is_empty()
                || now.saturating_sub(file.read_at) < LONGEST_PAUSE
        });
        let due: Vec<_> = self
            .rewritten_files
            .files
            .iter()
            .filter(|(_, file)| file.due.is_some_and(|due| due <= now))
            .map(|(key, _)| *key)
            .collect();
        // A member that only the run-tree watch knows has no view to scan.
        if !due.is_empty() {
            self.owned_watch.unsettle();
        }
        let deadline = maps_deadline();
        for key in due {
            if self.rewritten_files.files[&key].asked {
                let users = if self.has_hooks_in_its_new_bytes(key) {
                    BTreeSet::new()
                } else {
                    self.users_left(&self.rewritten_files.files[&key].views, key, deadline)
                };
                let file = self.rewritten_files.files.entry(key).or_default();
                file.views = users;
                if file.views.is_empty() {
                    file.ends();
                    continue;
                }
            }
            let file = &self.rewritten_files.files[&key];
            let pids: Vec<_> = self
                .view_table
                .views()
                .iter()
                .filter(|view| file.views.contains(&view.id()))
                .map(|view| (view.id(), view.pid()))
                .collect();
            let refused = self.publish.pinned().rejects(key);
            if refused || self.retire.rejected_keys().contains(&key) {
                if !file.proved
                    || (refused && !self.publish.pinned().rewritten().contains_key(&key))
                {
                    // Two files, or nobody knows: the refusal stays.
                    self.rewritten_files.files.remove(&key);
                    continue;
                }
                let plan = self.publish.plan();
                if self.retire.rejected_keys().contains(&key)
                    || file.slots.iter().any(|slot| plan.is_active(*slot))
                {
                    if let Some(file) = self.rewritten_files.files.get_mut(&key) {
                        file.waits_for_hooks(now);
                    }
                    continue;
                }
                let hooks = session.old_hooks(&file.slots, &file.objects);
                if hooks != OldHooks::Off
                    && let Some(file) = self.rewritten_files.files.get_mut(&key)
                {
                    file.waits_for_hooks(now);
                }
                match hooks {
                    OldHooks::Off => {}
                    OldHooks::Function => continue,
                    OldHooks::Loader(contexts) => {
                        let context = |id| self.loader_registry.context(id);
                        let views: BTreeSet<_> = contexts
                            .into_iter()
                            .filter_map(|id| context(id).map(|context| context.spec.view))
                            .collect();
                        for view in views {
                            self.queue_retirement(
                                view,
                                RetirementCause::ExecRefresh,
                                pending_views,
                            );
                        }
                        continue;
                    }
                }
                self.learn.forget_run_modules_of(key);
                self.inputs.forget_functions_of(key);
                self.publish.admit_rewritten(key);
                if let Some(file) = self.rewritten_files.files.get_mut(&key) {
                    self.publish.note_replaced(std::mem::take(&mut file.known));
                }
            }
            for (_, pid) in pids {
                self.request_refresh(pid, Some(now));
            }
            let file = self.rewritten_files.files.entry(key).or_default();
            file.was_read(now);
            file.proved = false;
            file.slots.clear();
            file.objects.clear();
        }
    }

    /// The modules of the old bytes whose file has hooks again: their gap
    /// ends here, the calls from now on are counted under the new bytes.
    pub(in crate::discovery::engine) fn modules_read_again(&mut self) -> BTreeSet<plan::ModuleId> {
        let mut again = BTreeSet::new();
        let (plan, pins) = (self.publish.plan(), self.publish.pinned());
        for (key, file) in &mut self.rewritten_files.files {
            if file.waits() || file.modules.is_empty() {
                continue;
            }
            let objects = pins.objects_under(*key);
            if plan
                .slots
                .iter()
                .any(|slot| objects.contains(&slot.object) && plan.is_active(slot.index))
            {
                again.append(&mut file.modules);
            }
        }
        again
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No number of rewrites ends the readings, they only get rarer, and a
    /// file that calms down starts over.
    #[test]
    fn a_file_written_again_and_again_is_read_ever_more_rarely_but_never_given_up() {
        let key = ObjectKey {
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode: 7,
        };
        let mut files = RewrittenFiles::empty();
        let mut now = 5 * LONGEST_PAUSE;
        let mut change = |files: &mut RewrittenFiles, wait: u64| {
            now += wait;
            let pause = files.note(key, now).unwrap();
            assert_eq!(files.note(key, now), None, "one reading is owed, not two");
            now += pause;
            let file = files.files.get_mut(&key).unwrap();
            assert!(file.waits() && file.due == Some(now));
            file.was_read(now);
            pause / SECOND
        };
        // A reading that has to be repeated does not count as a change.
        assert_eq!(change(&mut files, 1), 0);
        for retry in [2, 4, 8] {
            let file = files.files.get_mut(&key).unwrap();
            file.was_read(file.read_at);
            assert_eq!(file.due, Some(file.read_at + retry * SECOND));
        }
        files.files.clear();
        let pauses: Vec<_> = (0..100).map(|_| change(&mut files, 1)).collect();
        assert_eq!(pauses[..9], [0, 0, 1, 2, 4, 8, 16, 32, 60]);
        assert!(pauses[9..].iter().all(|pause| *pause == 60));
        assert_eq!(change(&mut files, LONGEST_PAUSE), 0);
    }
}
