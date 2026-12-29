//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Is this still the file whose bytes were read? One owner answers for every
//! copy of an opened object.
//!
//! The kernel gives a file a new ctime for new bytes, but also for a new
//! mode, owner, name or timestamp. A new ctime alone therefore decides
//! nothing: the bytes are read again, in steps, and their digest decides.
//! Until then the answer is [`FileAnswer::Reading`], and nobody may count a
//! call as one of the proven file.

use std::collections::BTreeMap;
use std::os::unix::fs::FileExt as _;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use p11scope_providers::FileAnswer;
use scopekit_heldfile::hash::RunningDigest;
use scopekit_identity::file::Sameness;
use scopekit_identity::file::change::{Pin, pin_of};

/// One step reads this much at a time, and starts no further read after
/// `STEP_TIME`.
const CHUNK_BYTES: usize = 256 * 1024;
pub(super) const STEP_TIME: Duration = Duration::from_millis(10);

/// How long work that needs an answer now waits for all its files together:
/// enough for files of usual size.
pub(crate) const SOON: Duration = Duration::from_millis(100);
/// How long the end of a capture waits for all files that are read again. On a
/// filesystem that keeps whole seconds a reading starts only after 2 s
/// ([`Pin::same_ctime_for`]); the rest is for reading.
pub(crate) const LAST_READING_TIME: Duration = Duration::from_millis(2_500);

/// Shared by all copies of one opened object: they get one answer, and the
/// file is read again once.
#[derive(Debug, Clone)]
pub(crate) struct FileProof(Arc<Mutex<Standing>>);

#[derive(Debug)]
struct Standing {
    /// The metadata under which the bytes were last known to be the same.
    accepted: Pin,
    /// The answer that stays: changed or unreadable.
    lost: Option<FileAnswer>,
    reading: Option<Reading>,
    /// What the bytes said, and under which metadata, where the file is lost
    /// for its metadata alone.
    bytes: Option<(Pin, FileAnswer)>,
}

impl Standing {
    /// Reads `file` again, one step of at most `time`: proven when it still has
    /// the bytes of `digest` under the metadata `now`.
    fn read_on(
        &mut self,
        file: &std::fs::File,
        now: Pin,
        digest: &str,
        time: Duration,
    ) -> Result<FileAnswer, String> {
        if self.reading.as_ref().is_none_or(|old| old.pin != now) {
            self.reading = Some(Reading::of(now));
        }
        let Some(reading) = self
            .reading
            .as_mut()
            .filter(|one| one.may_start() && !time.is_zero())
        else {
            return Ok(FileAnswer::Reading);
        };
        let read = match reading.step(file, time.min(STEP_TIME)) {
            Ok(Some(read)) => read,
            Ok(None) => return Ok(FileAnswer::Reading),
            // It is not proven any more, but nobody saw other bytes.
            Err(_) => {
                self.reading = None;
                return Ok(FileAnswer::Unreadable);
            }
        };
        self.reading = None;
        // The digest is of one state only if nothing changed meanwhile.
        Ok(if pin_of(file)? != now {
            FileAnswer::Reading
        } else if read == digest {
            FileAnswer::Proven
        } else {
            FileAnswer::Changed
        })
    }
}

#[derive(Debug)]
struct Reading {
    pin: Pin,
    since: Instant,
    at: u64,
    digest: RunningDigest,
}

impl Reading {
    fn of(pin: Pin) -> Self {
        Self {
            pin,
            since: crate::clock::now(),
            at: 0,
            digest: RunningDigest::default(),
        }
    }

    /// The reading starts this long after the ctime was first seen, so that a
    /// change during the reading shows.
    fn starts_at(&self) -> Instant {
        self.since + self.pin.same_ctime_for()
    }

    fn may_start(&self) -> bool {
        self.at > 0 || crate::clock::now() >= self.starts_at()
    }

    /// One step of about `time`. `Some` is the digest of all bytes there were.
    fn step(&mut self, file: &std::fs::File, time: Duration) -> std::io::Result<Option<String>> {
        let (_, size, _) = self.pin.parts();
        let started = crate::clock::now();
        let mut buffer = vec![0; CHUNK_BYTES];
        while self.at < size {
            let read = match file.read_at(&mut buffer, self.at) {
                Ok(read) => read,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            };
            // It got shorter: its metadata shows that, too.
            if read == 0 {
                break;
            }
            self.digest.update(&buffer[..read]);
            self.at += read as u64;
            if crate::clock::elapsed(&started) >= time && self.at < size {
                return Ok(None);
            }
        }
        Ok(Some(std::mem::take(&mut self.digest).finish()))
    }
}

/// Asks several files, which share the time until `deadline`. They take turns,
/// one step each, so that no file uses up the time of the others. The first
/// turn always reads a little; after the deadline a file is only looked at.
/// `ask` gets the file and the time for its step.
pub(crate) fn answers_by<File: Copy + Ord>(
    files: impl IntoIterator<Item = File>,
    deadline: Instant,
    ask: impl Fn(File, Duration) -> Result<FileAnswer, String>,
) -> BTreeMap<File, Result<FileAnswer, String>> {
    answers_unless(files, deadline, &|| false, ask)
}

/// [`answers_by`] for a wait that the user can stop.
pub(crate) fn answers_unless<File: Copy + Ord>(
    files: impl IntoIterator<Item = File>,
    deadline: Instant,
    stopped: &dyn Fn() -> bool,
    ask: impl Fn(File, Duration) -> Result<FileAnswer, String>,
) -> BTreeMap<File, Result<FileAnswer, String>> {
    const PAUSE: Duration = Duration::from_millis(2);
    let mut given = BTreeMap::new();
    let mut waiting: Vec<File> = files.into_iter().collect();
    let mut least = Duration::from_millis(1);
    loop {
        let began = crate::clock::now();
        waiting.retain(|&file| {
            let left = deadline.saturating_duration_since(crate::clock::now());
            let answer = ask(file, left.max(least));
            least = Duration::ZERO;
            let reading = answer == Ok(FileAnswer::Reading);
            given.insert(file, answer);
            reading
        });
        if waiting.is_empty() || crate::clock::now() >= deadline || stopped() {
            return given;
        }
        if crate::clock::elapsed(&began) < PAUSE {
            crate::clock::sleep(PAUSE);
        }
    }
}

impl super::Entry {
    /// Whether this is still the file whose bytes were read. Overlayfs shows
    /// the same metadata for the lower and the upper file, so reading the
    /// open one again says nothing about the other.
    pub(super) fn ask(&self) -> Result<FileAnswer, String> {
        self.ask_for(STEP_TIME)
    }

    /// The same with a step of at most `time`; none when that is zero.
    pub(super) fn ask_for(&self, time: Duration) -> Result<FileAnswer, String> {
        let own = self
            .proof
            .ask_for(&self.file, &self.sha256, self.readable_again(), time)?;
        Ok(self.by_any_name(own, |name| name.ask_for(&self.sha256, time)))
    }

    /// Whether the file has other bytes, by any of its names. Not a proof for a
    /// new hook: that is for [`Self::ask`] to give.
    pub(super) fn ask_bytes(&self, time: Duration) -> Result<FileAnswer, String> {
        let own = self
            .proof
            .ask_bytes(&self.file, &self.sha256, self.readable_again(), time)?;
        Ok(self.by_any_name(own, |name| {
            let again = name.readable_again();
            name.proof.ask_bytes(&name.file, &self.sha256, again, time)
        }))
    }

    /// What is known about the bytes that the hooks of this file are in. What the
    /// path shows says nothing about a file below a changed copy: programs that
    /// loaded it before still have it, with its hooks.
    pub(super) fn answer_for_hooks(&self, time: Duration) -> FileAnswer {
        match self.ask_bytes(time) {
            Ok(FileAnswer::Proven) => FileAnswer::Proven,
            Ok(answer) if !self.pre_copy_up || self.names.have_no_hooks() => answer,
            Ok(_) | Err(_) => FileAnswer::Unreadable,
        }
    }

    pub(super) fn ask_until(&self, deadline: Instant) -> Result<FileAnswer, String> {
        let own =
            self.proof
                .ask_until(&self.file, &self.sha256, self.readable_again(), deadline)?;
        let mut answer = self.by_any_name(own, |name| name.ask_for(&self.sha256, STEP_TIME));
        // Another name of the file is being read again.
        while answer == FileAnswer::Reading && crate::clock::now() < deadline {
            crate::clock::sleep(Duration::from_millis(2));
            answer = self.ask()?;
        }
        Ok(answer)
    }

    /// As if the bytes had been read under this metadata.
    #[cfg(test)]
    pub(super) fn set_pin(&mut self, pin: Pin) {
        self.pin = pin;
        self.proof = FileProof::new(pin);
    }

    #[cfg(test)]
    pub(super) fn repin(&mut self) {
        self.set_pin(pin_of(&self.file).unwrap());
    }

    /// Whether `other` is this same file, read a second time with the same
    /// result. Its reading then counts for this one, too.
    pub(super) fn takes_second_reading(&self, other: &Self) -> bool {
        let (ino, size, _) = self.proof.accepted().parts();
        let (other_ino, other_size, _) = other.proof.accepted().parts();
        let same = self.readable_again()
            && other.readable_again()
            && (ino, size) == (other_ino, other_size)
            && !self.sha256.is_empty()
            && self.sha256 == other.sha256
            && self.sameness(other) == Sameness::Same;
        if same {
            self.proof.read_elsewhere(other.proof.accepted());
        }
        same && self.proof.standing().lost.is_none()
    }

    pub(super) fn readable_again(&self) -> bool {
        !self.overlay && !self.pre_copy_up
    }
}

impl FileProof {
    pub(super) fn new(read_under: Pin) -> Self {
        Self(Arc::new(Mutex::new(Standing {
            accepted: read_under,
            lost: None,
            reading: None,
            bytes: None,
        })))
    }

    fn standing(&self) -> MutexGuard<'_, Standing> {
        // Every state between two statements is a safe one.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn accepted(&self) -> Pin {
        self.standing().accepted
    }

    /// Whether the file is known to be changed, or not readable, for good.
    pub(super) fn is_lost(&self) -> bool {
        self.standing().lost.is_some()
    }

    /// The file is a changed one for good.
    pub(super) fn lose(&self) {
        let mut standing = self.standing();
        standing.lost = Some(FileAnswer::Changed);
        standing.reading = None;
    }

    /// Whether two openings stand on the same metadata.
    pub(super) fn same_reading(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0) || self.accepted() == other.accepted()
    }

    /// Whether `file` is unchanged at this moment, without reading it again.
    pub(super) fn stands(&self, file: &std::fs::File) -> bool {
        let standing = self.standing();
        standing.lost.is_none() && pin_of(file).is_ok_and(|now| now == standing.accepted)
    }

    /// The answer now. While the file has to be read again, each call does
    /// one step of it. `digest` is the proven one; without one, or where the
    /// metadata cannot name one file (`readable_again` is false), a new ctime
    /// is a changed file.
    pub(super) fn ask(
        &self,
        file: &std::fs::File,
        digest: &str,
        readable_again: bool,
    ) -> Result<FileAnswer, String> {
        self.ask_for(file, digest, readable_again, STEP_TIME)
    }

    pub(super) fn ask_for(
        &self,
        file: &std::fs::File,
        digest: &str,
        readable_again: bool,
        time: Duration,
    ) -> Result<FileAnswer, String> {
        let mut standing = self.standing();
        if let Some(lost) = standing.lost {
            return Ok(lost);
        }
        let now = pin_of(file)?;
        if now == standing.accepted {
            standing.reading = None;
            return Ok(FileAnswer::Proven);
        }
        let (ino, size, _) = now.parts();
        let (proven_ino, proven_size, _) = standing.accepted.parts();
        if (ino, size) != (proven_ino, proven_size) || digest.is_empty() || !readable_again {
            standing.lost = Some(FileAnswer::Changed);
            standing.reading = None;
            return Ok(FileAnswer::Changed);
        }
        let answer = standing.read_on(file, now, digest, time)?;
        match answer {
            FileAnswer::Proven => standing.accepted = now,
            FileAnswer::Reading => {}
            FileAnswer::Changed | FileAnswer::Unreadable => standing.lost = Some(answer),
        }
        Ok(answer)
    }

    /// Whether the open file has other bytes. The same as [`Self::ask_for`]
    /// but for a file that is lost for its metadata alone: a new mode in a
    /// container copies the file to the upper layer, and the hooks in the file
    /// that was open before are as right as they were.
    fn ask_bytes(
        &self,
        file: &std::fs::File,
        digest: &str,
        readable_again: bool,
        time: Duration,
    ) -> Result<FileAnswer, String> {
        let answer = self.ask_for(file, digest, readable_again, time)?;
        if answer != FileAnswer::Changed || readable_again || digest.is_empty() {
            return Ok(answer);
        }
        let mut standing = self.standing();
        let now = pin_of(file)?;
        let answer = match standing.bytes {
            Some((_, FileAnswer::Changed)) => return Ok(FileAnswer::Changed),
            Some((read_under, answer)) if read_under == now => return Ok(answer),
            _ if now.parts().1 != standing.accepted.parts().1 => FileAnswer::Changed,
            _ => standing.read_on(file, now, digest, time)?,
        };
        if answer != FileAnswer::Reading {
            standing.bytes = Some((now, answer));
        }
        Ok(answer)
    }

    /// Asks until the file is read, at most until `deadline`.
    pub(super) fn ask_until(
        &self,
        file: &std::fs::File,
        digest: &str,
        readable_again: bool,
        deadline: Instant,
    ) -> Result<FileAnswer, String> {
        loop {
            let answer = self.ask(file, digest, readable_again)?;
            if answer != FileAnswer::Reading || crate::clock::now() >= deadline {
                return Ok(answer);
            }
            let starts = self.standing().reading.as_ref().map(Reading::may_start);
            if starts != Some(true) {
                crate::clock::sleep(Duration::from_millis(2));
            }
        }
    }

    /// Another opening of this same file read the same bytes under `newer`.
    /// That was the second reading.
    pub(super) fn read_elsewhere(&self, newer: Pin) {
        let mut standing = self.standing();
        let (ino, size, ctime) = newer.parts();
        let (proven_ino, proven_size, proven_ctime) = standing.accepted.parts();
        if standing.lost.is_none()
            && (ino, size) == (proven_ino, proven_size)
            && ctime > proven_ctime
        {
            standing.accepted = newer;
            standing.reading = None;
        }
    }
}

#[cfg(test)]
mod tests;
