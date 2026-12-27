//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The kernel's answers of the passes over a cgroup.
//!
//! Each question costs the kernel some milliseconds, and a pass must not wait
//! for all programs of a large cgroup. So a pass asks a limited number of
//! questions, the others wait for the next pass, and the answers are kept.
//!
//! An answer is about one mapping of one program and one file as it was opened.
//! If anything of that looks different, it is a new question. A program can
//! still put another file into the same place without a trace in its memory map,
//! for example when it loads the library again after a change in its container.
//! So no answer stands for ever: in each pass some are asked again, those in turn
//! that are not "the same file" first, because they cost data as long as they stand.

use super::*;
use scopekit_identity::Stamp;
use std::time::SystemTime;

/// New questions in one pass.
pub(crate) const QUESTIONS_PER_PASS: u32 = 64;
/// Old questions that may be asked again in one pass, the longest unasked first.
const ASKED_AGAIN_PER_PASS: usize = 16;
/// How many of them are kept for the answers "the same file", so that many
/// others cannot keep these from their turn.
const SAME_AGAIN_PER_PASS: usize = 4;
/// No question starts after this much time of a pass went into them. One alone
/// can take half a second on a busy machine.
const TIME_PER_PASS: Duration = Duration::from_millis(500);
/// Answers kept from pass to pass, those used last.
const ANSWERS_KEPT: usize = 8192;
/// An answer that so many passes did not need is about a program that is gone.
const KEPT_UNUSED_PASSES: u64 = 64;

/// Whether this mapping of a program is this file as it was opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Question {
    pid: u32,
    start_time: u64,
    range: (u64, u64),
    /// The device and inode of the row in the memory map.
    mapped: ObjectKey,
    file: Stamp,
}

#[derive(Debug, Clone, Copy)]
struct Answer {
    outcome: WitnessOutcome,
    /// The pass in which it was asked, or had its turn to be asked again.
    asked: u64,
    used: u64,
    is_due: bool,
}

/// The proof for a pass over a cgroup: what an earlier pass was told, or a
/// question out of this pass's share ([`Answers`]). `file` was opened in this
/// pass.
pub(super) fn prove_within_pass(
    pid: u32,
    file: &File,
    held: &MappedFile,
    key: ObjectKey,
    ranges: &[(u64, u64)],
    budget: &mut CaptureWorkBudget,
) -> WitnessOutcome {
    // Without the program that asks the kernel there is no question to spend.
    if let Some(diagnosis) = session_refusal() {
        return unavailable(diagnosis.stage);
    }
    let start_time = scopekit_procfs::stat::read_stat_path(format!("/proc/{pid}/stat"))
        .and_then(|stat| scopekit_procfs::stat::start_time_from_stat(&stat));
    let Ok(start_time) = start_time else {
        return unavailable(WitnessStage::TargetExited);
    };
    let Ok(metadata) = file.metadata() else {
        return unavailable(WitnessStage::FdClone);
    };
    let file_as_opened = Stamp::of(&metadata);
    let questions: Vec<_> = (ranges.iter())
        .map(|&range| Question {
            pid,
            start_time,
            range,
            mapped: key,
            file: file_as_opened,
        })
        .collect();
    match budget.overlay_answers().next(&questions) {
        Next::Known(outcome) => return outcome,
        Next::Wait => return unavailable(WitnessStage::WaitsForNextPass),
        Next::Ask => {}
    }
    let (outcome, took) = ask_kernel(pid, file, held, key, ranges, budget);
    budget.overlay_answers().note(&questions, outcome, took)
}

/// Why no question can be asked in this run, if the load has failed.
fn session_refusal() -> Option<WitnessDiagnosis> {
    let session = witness_session().lock().ok()?;
    session.unavailable
}

/// What a pass does with a question.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Next {
    Known(WitnessOutcome),
    Ask,
    /// This pass has asked enough.
    Wait,
}

/// The answers so far, and what the current pass may still ask.
#[derive(Debug)]
pub(crate) struct Answers {
    kept: BTreeMap<Question, Answer>,
    pass: u64,
    began: SystemTime,
    asked: u32,
    spent: Duration,
}

impl Default for Answers {
    fn default() -> Self {
        Self {
            kept: BTreeMap::new(),
            pass: 0,
            began: crate::clock::system_now(),
            asked: 0,
            spent: Duration::ZERO,
        }
    }
}

impl Answers {
    /// A new pass begins. Every file that it asks about is opened after `now`.
    pub(crate) fn begin_pass(&mut self, now: SystemTime) {
        self.pass += 1;
        self.began = now;
        self.asked = 0;
        self.spent = Duration::ZERO;
        let recent = self.pass.saturating_sub(KEPT_UNUSED_PASSES);
        self.kept.retain(|_, it| it.used >= recent);
        if self.kept.len() > ANSWERS_KEPT {
            let mut used: Vec<_> = self.kept.values().map(|it| it.used).collect();
            used.sort_unstable();
            let oldest = used[used.len() - ANSWERS_KEPT];
            self.kept.retain(|_, it| it.used >= oldest);
        }
        self.give_turns();
    }

    /// Whose turn it is to be asked again in this pass.
    fn give_turns(&mut self) {
        let is_same = |it: &&mut Answer| it.outcome.verdict == WitnessVerdict::SameFile;
        let (mut same, mut others): (Vec<_>, Vec<_>) = self.kept.values_mut().partition(is_same);
        for answers in [&mut same, &mut others] {
            answers.sort_by_key(|it| it.asked);
            answers.iter_mut().for_each(|it| it.is_due = false);
        }
        let for_same = same.len().min(SAME_AGAIN_PER_PASS);
        let turns = (others.into_iter())
            .take(ASKED_AGAIN_PER_PASS - for_same)
            .chain(same);
        for answer in turns.take(ASKED_AGAIN_PER_PASS) {
            answer.is_due = true;
            // A program that has ended does not come back for its turn.
            answer.asked = self.pass;
        }
    }

    /// What to do about all `questions` of one program and file together.
    fn next(&mut self, questions: &[Question]) -> Next {
        let may_ask = self.asked < QUESTIONS_PER_PASS && self.spent < TIME_PER_PASS;
        match self.known(questions) {
            Some((_, true)) | None if may_ask => Next::Ask,
            Some((outcome, _)) => Next::Known(outcome),
            None => Next::Wait,
        }
    }

    /// The answer to all `questions` together if each has one, and whether it
    /// is the turn of one of them.
    fn known(&mut self, questions: &[Question]) -> Option<(WitnessOutcome, bool)> {
        let mut known: Option<(WitnessOutcome, bool)> = None;
        for question in questions {
            let answer = self.kept.get_mut(question)?;
            answer.used = self.pass;
            let (outcome, is_due) = known.unwrap_or((answer.outcome, false));
            let decides = rank(outcome.verdict) < rank(answer.outcome.verdict);
            let outcome = if decides { answer.outcome } else { outcome };
            known = Some((outcome, is_due || answer.is_due));
        }
        known
    }

    /// The kernel was asked and it took so long. Returns what counts now: when
    /// it gave no answer this time, an earlier one stands.
    fn note(
        &mut self,
        questions: &[Question],
        outcome: WitnessOutcome,
        took: Duration,
    ) -> WitnessOutcome {
        self.asked += 1;
        self.spent += took;
        if matches!(outcome.verdict, WitnessVerdict::Failed(_))
            && let Some((earlier, _)) = self.known(questions)
            && !matches!(earlier.verdict, WitnessVerdict::Failed(_))
        {
            for question in questions {
                if let Some(answer) = self.kept.get_mut(question) {
                    answer.is_due = false;
                }
            }
            return earlier;
        }
        for question in questions {
            // The file may have been copied between its opening and the reading
            // of its stamp. Not if its last change was before the pass began.
            if question.file.is_settled(self.began) {
                let answer = Answer {
                    outcome,
                    asked: self.pass,
                    used: self.pass,
                    is_due: false,
                };
                self.kept.insert(*question, answer);
            }
        }
        outcome
    }
}

/// One mapping of another file decides for all, one without a proof leaves all
/// without.
fn rank(verdict: WitnessVerdict) -> u8 {
    match verdict {
        WitnessVerdict::SameFile => 0,
        WitnessVerdict::Failed(_) => 1,
        WitnessVerdict::OtherFile => 2,
    }
}

#[cfg(test)]
impl Answers {
    pub(super) fn spend_share_for_test(&mut self) {
        self.asked = QUESTIONS_PER_PASS;
    }
}

#[cfg(test)]
mod tests;
