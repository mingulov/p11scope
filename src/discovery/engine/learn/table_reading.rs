//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The function tables of files found by file learning. Learning knows the
//! exported functions of a file only. An application calls through the
//! function table, and that can lead to other functions, so a process that
//! opened the file is scanned until its table was read.

use super::*;
use crate::discovery::engine::rewritten_files::{doubled_pause, maps_deadline, pin_maps};
use crate::discovery::identity::kernel_key::are_apart;
use scopekit_identity::file::keys::StatFileId;

const SECOND: u64 = 1_000_000_000;
/// Processes remembered for one file.
const OPENERS: usize = 1024;
/// A process opens a file before it maps it. One that still has not after this
/// many looks only read it.
const LOOKS_BEFORE_MAPPED: u8 = 3;
/// Processes whose maps are read in one tick, over all files.
const LOOKS_PER_TICK: usize = 64;

fn pause_after(times: u32) -> u64 {
    doubled_pause(times.saturating_sub(1))
}

/// A process that opened a learned file.
#[derive(Debug, Default)]
struct Opener {
    /// When it was looked at last, as a running number. New ones come first.
    turn: u64,
    /// When it is looked at again.
    due: u64,
    /// How often it was looked at in vain.
    looks: u8,
    /// The last time its maps could not be read.
    unread: bool,
    /// Scans that were asked for.
    asks: u32,
    /// It seems only to read the file: the scan that was asked for is its last.
    last_scan: bool,
}

/// A learned file whose function table was not read yet.
#[derive(Debug)]
pub(in crate::discovery::engine) struct UnreadTable {
    /// The file as the learner names it, birth included: the openers
    /// of a successor under reused numbers do not join this table.
    identity: StatFileId,
    openers: BTreeMap<u32, Opener>,
    due: u64,
    /// The end of the second in which it had its last turn.
    rests_until: u64,
    /// When it had its last turn, as a running number.
    turn: u64,
    /// Scans that were asked for.
    asks: u32,
}

impl UnreadTable {
    fn new(identity: StatFileId, openers: impl IntoIterator<Item = u32>) -> Self {
        let openers = openers.into_iter().take(OPENERS);
        Self {
            identity,
            openers: openers.map(|pid| (pid, Opener::default())).collect(),
            due: 0,
            rests_until: 0,
            turn: 0,
            asks: 0,
        }
    }

    /// A process that is known already changes nothing. A new one is looked at
    /// soon, and that changes nothing for the others.
    fn opened_by(&mut self, pid: u32) {
        if self.openers.contains_key(&pid) {
            return;
        }
        if self.openers.len() >= OPENERS {
            // Rather forget one that did not map the file when it was looked at.
            let openers = self.openers.iter();
            let in_vain = openers.filter(|(_, opener)| opener.looks > 0 && !opener.unread);
            let Some(forgotten) = in_vain.max_by_key(|(_, opener)| opener.looks) else {
                return;
            };
            let forgotten = *forgotten.0;
            self.openers.remove(&forgotten);
        }
        self.openers.insert(pid, Opener::default());
        self.due = self.rests_until;
    }

    /// A scan of this process ran to its end. One that only reads the file has
    /// nothing more to show.
    fn scanned(&mut self, pid: u32) {
        if self
            .openers
            .get(&pid)
            .is_some_and(|opener| opener.last_scan)
        {
            self.openers.remove(&pid);
        }
    }

    /// Gives the file its turn: picks the process to scan, one that maps the
    /// file, and of those the one whose turn was longest ago. Looks at one
    /// process at least. When `looks` or the time run out before all that are
    /// due were looked at, the file stays due and the rest comes first.
    fn next_to_scan(
        &mut self,
        now: u64,
        turn: u64,
        looks: &mut usize,
        deadline: std::time::Instant,
        maps_it: impl Fn(u32) -> Maps,
    ) -> Option<u32> {
        self.turn = turn;
        let openers = self.openers.iter();
        let mut order: Vec<_> = openers
            .filter(|(_, it)| it.due <= now)
            .map(|(pid, it)| (it.turn, *pid))
            .collect();
        order.sort_unstable();
        let mut chosen = None;
        for (number, (_, pid)) in order.into_iter().enumerate() {
            if number > 0 && (*looks == 0 || crate::clock::now() >= deadline) {
                return None;
            }
            *looks = looks.saturating_sub(1);
            let maps = maps_it(pid);
            if maps == Maps::ProcessGone {
                self.openers.remove(&pid);
                continue;
            }
            let opener = self.openers.entry(pid).or_default();
            opener.turn = turn;
            opener.unread = maps == Maps::Unread;
            if maps == Maps::Yes {
                opener.looks = 0;
                opener.last_scan = false;
                chosen = Some(pid);
                break;
            }
            opener.looks = opener.looks.saturating_add(1);
            if opener.looks < LOOKS_BEFORE_MAPPED {
                opener.due = now.saturating_add(pause_after(opener.looks.into()));
            }
        }
        // On an overlay the maps can name the file differently, so one that
        // seems to read it only is scanned once all the same. One whose maps
        // could not be read stays.
        let chosen = chosen.or_else(|| {
            let mut others = self.openers.iter_mut();
            let in_vain = |it: &Opener| it.due <= now && it.looks >= LOOKS_BEFORE_MAPPED;
            let (pid, opener) = others.find(|(_, opener)| in_vain(opener))?;
            opener.last_scan = !opener.unread;
            Some(*pid)
        });
        if let Some(opener) = chosen.and_then(|pid| self.openers.get_mut(&pid)) {
            opener.asks = opener.asks.saturating_add(1);
            opener.due = now.saturating_add(pause_after(opener.asks));
            self.asks = self.asks.saturating_add(1);
        }
        self.rests_until = now.saturating_add(SECOND);
        let next = self.openers.values().map(|opener| opener.due).min();
        self.due = next.unwrap_or(u64::MAX).max(self.rests_until);
        chosen
    }
}

/// What a scan told of the table of a learned file. Of two files under one key
/// the later answer counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ReadTable {
    /// All its functions are known.
    Known,
    /// The same, but the file has functions that only its tables name, and no
    /// program was seen receiving a table. It can be another one, on the heap,
    /// where no scan finds it.
    NotReturned,
    /// It leads to functions that neither the exports nor the file's own
    /// tables name.
    Beyond,
}

/// Whether a process maps a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Maps {
    Yes,
    No,
    /// Its maps could not be read, or not in time.
    Unread,
    ProcessGone,
}

fn maps_of(pid: u32, key: ObjectKey, deadline: std::time::Instant) -> Maps {
    let pin = PidPin::open(pid).ok();
    match pin.as_ref().and_then(|pin| pin_maps(pin, key, deadline)) {
        Some(true) => Maps::Yes,
        Some(false) => Maps::No,
        None if crate::process::number_is_free(pid)
            || pin.is_some_and(|pin| pin.original_exited() == Ok(true)) =>
        {
            Maps::ProcessGone
        }
        None => Maps::Unread,
    }
}

impl LearnState {
    /// `pid` opened a file. Only one whose table is still to be read matters.
    pub(super) fn note_opener(&mut self, identity: StatFileId, pid: u32) {
        let mut files = self.unread_tables.values_mut();
        if let Some(file) = files.find(|file| file.identity == identity) {
            file.opened_by(pid);
        }
    }

    /// How often a scan was asked for, by file.
    #[cfg(test)]
    pub(in crate::discovery::engine) fn table_scans_asked(&self) -> Vec<u32> {
        let files = self.unread_tables.values();
        files.map(|file| file.asks).collect()
    }
}

impl Engine {
    /// `key` was learned from its exports. Unless a scan has read its table
    /// already, that is owed from now on.
    pub(in crate::discovery::engine) fn owe_table(
        &mut self,
        key: ObjectKey,
        identity: StatFileId,
        openers: &BTreeSet<u32>,
    ) {
        let settled = |read| matches!(read, Some(ReadTable::Beyond | ReadTable::Known));
        if self.learn.unread_tables.contains_key(&key) || settled(self.read_table(key)) {
            return;
        }
        if self.learn.unread_tables.len() >= crate::fanotify::LEARNED_FILES_PER_CAPTURE_CAP {
            self.learn.learned_cap_skipped = self.learn.learned_cap_skipped.saturating_add(1);
            self.mark_partial(
                crate::render::LEARNED_SKIP_SUBJECT,
                crate::report_reasons::LEARNED_TABLE_CAP_REASON,
            );
            return;
        }
        let file = UnreadTable::new(identity, openers.iter().copied());
        self.learn.unread_tables.insert(key, file);
    }

    #[cfg(test)]
    pub(in crate::discovery::engine) fn owe_table_for_test(
        &mut self,
        key: ObjectKey,
        identity: StatFileId,
    ) {
        self.owe_table(key, identity, &BTreeSet::new());
    }

    /// The exported functions of the staged file. A changed copy is another file
    /// under the same key.
    fn proved_functions(&self, key: ObjectKey, path: &str) -> impl Iterator<Item = &(String, u64)> {
        let own = self.inputs.kernel_file(key, path);
        let staged = self.inputs.prearm_input().into_iter();
        let inputs = staged.flat_map(|staged| &staged.inputs);
        inputs
            .filter(move |input| input.key == key)
            .filter(move |input| !are_apart(self.inputs.kernel_file(key, &input.path), own))
            .flat_map(|input| &input.proved)
    }

    /// Where the exported functions of the staged file start.
    pub(super) fn proved_exports(&self, key: ObjectKey, path: &str) -> BTreeSet<u64> {
        let proved = self.proved_functions(key, path);
        proved.map(|(_, offset)| *offset).collect()
    }

    /// Whether the staged file `key` exports all functions that a provider of
    /// its version has.
    pub(in crate::discovery::engine) fn exports_every_function(&self, key: ObjectKey) -> bool {
        let mut paths = self.inputs.staged_paths(key).peekable();
        paths.peek().is_some()
            && paths.all(|path| {
                let proved = self.proved_functions(key, path);
                let exported: BTreeSet<&str> = proved.map(|(name, _)| name.as_str()).collect();
                crate::render::standard_functions(&exported).all(|name| exported.contains(name))
            })
    }

    /// `None` while no scan has read the table of `key`. A library and its
    /// changed copy have one key: then the tables of both are to be read.
    fn read_table(&self, key: ObjectKey) -> Option<ReadTable> {
        let paths = self.inputs.staged_paths(key);
        let read: Option<Vec<_>> = paths
            .map(|path| self.read_table_of_file(key, path))
            .collect();
        read?
            .into_iter()
            .max()
            .or_else(|| self.read_table_of_file(key, ""))
    }

    fn read_table_of_file(&self, key: ObjectKey, path: &str) -> Option<ReadTable> {
        let modules = self.publish.modules();
        let planned = modules.iter().map(|module| module.object);
        let file = self.object_of_file(key, path, planned.collect())?;
        let mut known = self.proved_exports(key, path);
        let exported = known.len();
        let own = self.inputs.kernel_file(key, path);
        let from_file = (self.learn).tables_read_from_file(&self.inputs, key, own);
        known.extend(from_file.flat_map(|table| table.entries.iter().map(|it| it.file_offset)));
        // The file may tell more as long as it is searched.
        let only_in_tables = known.len() > exported || self.learn.is_searched(key);
        let mut read = false;
        let mut beyond = false;
        let mut returned = false;
        let scanned = |module: &&ReconciledModule| !module.scanned.is_read_from_file();
        let modules = modules.iter().filter(scanned);
        for module in modules.filter(|module| module.object == file) {
            for (table, objects) in module.scanned.tables.iter().zip(&module.entry_objects) {
                returned |= table.live_return;
                for (entry, object) in table.entries.iter().zip(objects) {
                    read = true;
                    beyond |= *object != file || !known.contains(&entry.file_offset);
                }
            }
        }
        read.then_some(match (beyond, only_in_tables && !returned) {
            (true, _) => ReadTable::Beyond,
            (false, true) => ReadTable::NotReturned,
            (false, false) => ReadTable::Known,
        })
    }

    /// Asks for a scan of a process that has a learned file whose table is
    /// still to be read. The poll of quiet processes finds them too, but with
    /// many processes only after minutes.
    pub(in crate::discovery::engine) fn read_learned_tables(&mut self, now: Option<u64>) {
        let Some(now) = now else { return };
        let files = self.learn.unread_tables.iter();
        let mut due: Vec<_> = files
            .filter(|(_, file)| file.due <= now)
            .map(|(key, file)| (file.turn, *key))
            .collect();
        due.sort_unstable();
        let mut scans = MAX_POLLING_RESCANS;
        let mut looks = LOOKS_PER_TICK;
        let deadline = maps_deadline();
        for (_, key) in due {
            match self.settle_read_table(key) {
                None => {}
                // Another scan would show the same.
                Some(ReadTable::NotReturned) => {
                    if let Some(file) = self.learn.unread_tables.get_mut(&key) {
                        file.due = now.saturating_add(SECOND);
                    }
                    continue;
                }
                Some(_) => continue,
            }
            if scans == 0
                || looks == 0
                || self.queue_is_busy()
                || (looks < LOOKS_PER_TICK && crate::clock::now() >= deadline)
            {
                break;
            }
            self.learn.table_turns += 1;
            let turn = self.learn.table_turns;
            let Some(file) = self.learn.unread_tables.get_mut(&key) else {
                continue;
            };
            let next = file.next_to_scan(now, turn, &mut looks, deadline, |pid| {
                maps_of(pid, key, deadline)
            });
            if let Some(pid) = next {
                scans -= 1;
                self.request_look(pid, Some(now));
            }
        }
    }

    /// A scan of this process ran to its end.
    pub(in crate::discovery::engine) fn note_scanned_opener(&mut self, pid: u32) {
        for file in self.learn.unread_tables.values_mut() {
            file.scanned(pid);
        }
    }

    /// Ends what is owed for a file whose table was read. Calls through a table
    /// that leads elsewhere were missing until then.
    fn settle_read_table(&mut self, key: ObjectKey) -> Option<ReadTable> {
        let read = self.read_table(key)?;
        if read != ReadTable::NotReturned {
            self.learn.unread_tables.remove(&key);
        }
        if read == ReadTable::Beyond {
            self.name_unread_table(key);
        }
        Some(read)
    }

    /// Whether tables were read from each of the staged files with this key.
    fn every_file_has_a_table(&self, key: ObjectKey) -> bool {
        let mut paths = self.inputs.staged_paths(key).peekable();
        paths.peek().is_some()
            && paths.all(|path| {
                let file = self.inputs.kernel_file(key, path);
                let mut tables = (self.learn).tables_read_from_file(&self.inputs, key, file);
                tables.next().is_some()
            })
    }

    /// The capture ends: a table that was never read is a gap, and so is one
    /// that no program was seen receiving.
    pub(super) fn name_unread_tables(&mut self) {
        let keys: Vec<_> = self.learn.unread_tables.keys().copied().collect();
        for key in keys {
            self.settle_read_table(key);
        }
        for key in std::mem::take(&mut self.learn.unread_tables).into_keys() {
            if self.every_file_has_a_table(key) {
                self.mark_partial(
                    crate::render::LEARNED_SKIP_SUBJECT,
                    crate::report_reasons::LEARNED_TABLE_FILE_ONLY_REASON,
                );
            } else {
                self.name_unread_table(key);
            }
        }
        // Where the table of a file leads that is still searched, nobody knows.
        for key in self.learn.late_searches() {
            if self.read_table(key).is_none() {
                self.name_unread_table(key);
            }
        }
    }

    pub(in crate::discovery::engine) fn name_unread_table(&mut self, key: ObjectKey) {
        let unread = self
            .inputs
            .staged_paths(key)
            .filter(|path| self.read_table_of_file(key, path) != Some(ReadTable::Known));
        let mut files: Vec<_> = unread
            .map(|path| self.inputs.kernel_file(key, path))
            .collect();
        if files.is_empty() {
            files.push(None);
        }
        for kernel in files {
            self.publish.note_never_hooked(key, kernel);
        }
        self.mark_partial(
            crate::render::LEARNED_SKIP_SUBJECT,
            crate::report_reasons::LEARNED_TABLE_LATE_REASON,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LATER: std::time::Duration = std::time::Duration::from_secs(600);

    fn look(file: &mut UnreadTable, second: u64, mappers: &[u32]) -> Option<u32> {
        let mut looks = usize::MAX;
        let maps = |pid| match mappers.contains(&pid) {
            true => Maps::Yes,
            false => Maps::No,
        };
        let later = std::time::Instant::now() + LATER;
        file.next_to_scan(second * SECOND, second + 1, &mut looks, later, maps)
    }

    /// Any number of processes that only read a file do not keep one out that
    /// maps it, and that one is scanned before them.
    #[test]
    fn readers_of_a_file_do_not_keep_out_the_process_that_maps_it() {
        const MAPPER: u32 = 1_000_000;
        let mut file = UnreadTable::new(StatFileId::from_word(1, 2, None), 0..OPENERS as u32);
        assert_eq!(look(&mut file, 1, &[MAPPER]), None);
        file.opened_by(MAPPER);
        assert_eq!(file.openers.len(), OPENERS);
        assert_eq!(look(&mut file, 2, &[MAPPER]), Some(MAPPER));
        // Nor do new readers push it out again.
        for reader in 0..2 * OPENERS as u32 {
            file.opened_by(2_000_000 + reader);
        }
        assert_eq!(look(&mut file, 3, &[MAPPER]), Some(MAPPER));
    }

    /// The processes that map a file take turns, and each has its own growing
    /// pause. A new one comes first and changes nothing for the others.
    #[test]
    fn each_process_that_maps_a_file_has_its_own_pause() {
        let mut file = UnreadTable::new(StatFileId::from_word(1, 2, None), [5, 6]);
        let mappers = [4, 5, 6];
        let scans: Vec<_> = (0..12)
            .filter_map(|second| {
                if second == 3 {
                    file.opened_by(4);
                }
                (file.due <= second * SECOND).then(|| look(&mut file, second, &mappers))
            })
            .map(Option::unwrap_or_default)
            .collect();
        assert_eq!(scans, [5, 6, 5, 4, 6, 5, 4, 6, 4, 5, 6]);
    }

    /// One that only reads the file goes when a scan of it ran to its end, not
    /// when that was asked for.
    #[test]
    fn a_reader_of_a_file_stays_until_it_was_scanned() {
        let mut file = UnreadTable::new(StatFileId::from_word(1, 2, None), [5]);
        let scans: Vec<_> = (0..6)
            .filter_map(|second| look(&mut file, second, &[]))
            .collect();
        assert_eq!(scans, [5, 5]);
        file.scanned(5);
        assert!(file.openers.is_empty());
    }

    /// Slow maps: when the time is over no other process is looked at, but one
    /// is every time, and the next time goes on behind it.
    #[test]
    fn slow_maps_end_a_look_and_the_next_one_goes_on_there() {
        let mut file = UnreadTable::new(StatFileId::from_word(1, 2, None), 0..5);
        let time = std::time::Duration::from_millis(20);
        let seen = std::cell::RefCell::new(Vec::new());
        for turn in 1..=4 {
            let deadline = std::time::Instant::now() + time;
            let slow = |pid| {
                seen.borrow_mut().push(pid);
                std::thread::sleep(time);
                match pid {
                    3 => Maps::Yes,
                    _ => Maps::Unread,
                }
            };
            assert_eq!(file.due, 0);
            let scan = file.next_to_scan(1, turn, &mut 64, deadline, slow);
            assert_eq!(scan, (turn == 4).then_some(3));
        }
        assert_eq!(*seen.borrow(), [0, 1, 2, 3]);
        assert_eq!(file.openers.len(), 5);
    }

    /// Only the end of a process takes it off the list. One whose maps cannot
    /// be read is scanned now and then, and stays.
    #[test]
    fn a_process_whose_maps_cannot_be_read_stays() {
        let (alive, ended) = (std::process::id(), 1_000_000_000);
        let key = ObjectKey {
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode: u64::MAX,
        };
        let now = std::time::Instant::now();
        assert_eq!(maps_of(alive, key, now + LATER), Maps::No);
        assert_eq!(maps_of(alive, key, now), Maps::Unread);
        assert_eq!(maps_of(ended, key, now), Maps::ProcessGone);

        let mut file = UnreadTable::new(StatFileId::from_word(1, 2, None), [alive, ended]);
        for second in 0..6 {
            let unread = |pid| maps_of(pid, key, now);
            file.next_to_scan(second * SECOND, second, &mut 64, now + LATER, unread);
            file.scanned(alive);
            assert!(file.openers.keys().eq([&alive]));
        }
        assert_eq!(file.asks, 2);
    }
}
