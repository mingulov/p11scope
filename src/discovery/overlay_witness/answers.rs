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
/// Old questions whose turn it is to be asked again at a time, the longest
/// unasked first. The next ones get their turn when all of these were asked.
const ASKED_AGAIN_PER_PASS: usize = 16;
/// How many of them are kept for the answers "the same file", so that many
/// others cannot keep these from their turn.
const SAME_AGAIN_PER_PASS: usize = 4;
/// No question starts after this much time of a pass went into them. One alone
/// can take half a second on a busy machine.
const TIME_PER_PASS: Duration = Duration::from_millis(500);
/// What the turns have for themselves in each pass, so that new programs and
/// slow answers cannot keep them from being asked: at least one always is.
const TURNS_PER_PASS: u32 = 8;
const TIME_FOR_TURNS: Duration = Duration::from_millis(100);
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
    /// The pass in which it was asked, or lost its turn.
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
    // Its load takes long on a busy machine and is no part of a question.
    if let Some(diagnosis) = preload_session() {
        return unavailable(diagnosis.stage);
    }
    let questions = match questions_about(pid, file, key, ranges) {
        Ok(questions) => questions,
        Err(stage) => return unavailable(stage),
    };
    match budget.overlay_answers().next(&questions) {
        Next::Known(outcome) => return outcome,
        Next::Wait => return unavailable(WitnessStage::WaitsForNextPass),
        Next::Ask => {}
    }
    let (outcome, took) = ask_kernel(pid, file, held, key, ranges, budget);
    budget.overlay_answers().note(&questions, outcome, took)
}

/// Ask the kernel now, outside a pass over a cgroup. The answer is kept: one
/// program is looked at again when a hook is attached in it, and when the
/// kernel gives no answer then (the second look can run out of time just
/// before the program ends), what it said about this very mapping and file
/// stands, as it does from pass to pass.
pub(super) fn prove_now(
    pid: u32,
    file: &File,
    held: &MappedFile,
    key: ObjectKey,
    ranges: &[(u64, u64)],
    budget: &mut CaptureWorkBudget,
) -> WitnessOutcome {
    keeping_the_answer(pid, file, key, ranges, budget, |budget| {
        ask_kernel(pid, file, held, key, ranges, budget)
    })
}

fn keeping_the_answer(
    pid: u32,
    file: &File,
    key: ObjectKey,
    ranges: &[(u64, u64)],
    budget: &mut CaptureWorkBudget,
    ask: impl FnOnce(&mut CaptureWorkBudget) -> (WitnessOutcome, Duration),
) -> WitnessOutcome {
    let questions = questions_about(pid, file, key, ranges);
    let (outcome, took) = ask(budget);
    match questions {
        Ok(questions) => budget.overlay_answers().note(&questions, outcome, took),
        Err(_) => outcome,
    }
}

/// The question about each of `ranges`, taken before the kernel is asked.
fn questions_about(
    pid: u32,
    file: &File,
    key: ObjectKey,
    ranges: &[(u64, u64)],
) -> Result<Vec<Question>, WitnessStage> {
    let start_time = scopekit_procfs::stat::read_stat_path(format!("/proc/{pid}/stat"))
        .and_then(|stat| scopekit_procfs::stat::start_time_from_stat(&stat))
        .map_err(|_| WitnessStage::TargetExited)?;
    let file = scopekit_identity::file::reading::read_open_file(file)
        .map_err(|_| WitnessStage::FdClone)?
        .stamp();
    let question = |&range| Question {
        pid,
        start_time,
        range,
        mapped: key,
        file,
    };
    Ok(ranges.iter().map(question).collect())
}

/// What a pass does with a question.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Next {
    Known(WitnessOutcome),
    Ask,
    /// This pass has asked enough.
    Wait,
}

/// Which file a program has at a key, as far as the last answer tells.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum FileSeen {
    Another,
    This(Stamp),
}

/// The answers so far, and what the current pass may still ask.
#[derive(Debug)]
pub(crate) struct Answers {
    kept: BTreeMap<Question, Answer>,
    pass: u64,
    began: SystemTime,
    all: Spent,
    turns: Spent,
    /// The pass in which the turns of now were given.
    turns_given: u64,
}

/// What went into the questions of this pass.
#[derive(Debug, Clone, Copy, Default)]
struct Spent {
    asked: u32,
    time: Duration,
}

impl Spent {
    fn is_below(self, questions: u32, time: Duration) -> bool {
        self.asked < questions && self.time < time
    }

    fn add(&mut self, took: Duration) {
        self.asked += 1;
        self.time += took;
    }
}

impl Default for Answers {
    fn default() -> Self {
        Self {
            kept: BTreeMap::new(),
            pass: 0,
            began: crate::clock::system_now(),
            all: Spent::default(),
            turns: Spent::default(),
            turns_given: 0,
        }
    }
}

impl Answers {
    /// A new pass begins. Every file that it asks about is opened after `now`.
    pub(crate) fn begin_pass(&mut self, now: SystemTime) {
        self.pass += 1;
        self.began = now;
        self.all = Spent::default();
        self.turns = Spent::default();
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

    /// The file that each program has at a key, by the answer used last.
    pub(crate) fn files_seen(&self) -> BTreeMap<(u32, ObjectKey), FileSeen> {
        let mut last = BTreeMap::new();
        for (question, answer) in &self.kept {
            let seen = match answer.outcome.verdict {
                WitnessVerdict::SameFile => FileSeen::This(question.file),
                WitnessVerdict::OtherFile => FileSeen::Another,
                WitnessVerdict::Failed(_) => continue,
            };
            let at = (last.entry((question.pid, question.mapped))).or_insert((answer.used, seen));
            *at = (*at).max((answer.used, seen));
        }
        (last.into_iter())
            .map(|(place, (_, seen))| (place, seen))
            .collect()
    }

    /// Whose turn it is to be asked again. Others get theirs when all of these
    /// were asked: a pass asks in the order of the programs, and the last ones
    /// would never be reached. A turn ends without a question when the program
    /// is gone, and when so many passes went by that each could be asked.
    fn give_turns(&mut self) {
        let is_over = self.pass >= self.turns_given + ASKED_AGAIN_PER_PASS as u64;
        for answer in self.kept.values_mut().filter(|it| it.is_due) {
            let was_looked_at = answer.used + 1 >= self.pass;
            if is_over || !was_looked_at {
                answer.is_due = false;
                answer.asked = self.pass;
            }
        }
        if self.kept.values().any(|it| it.is_due) {
            return;
        }
        self.turns_given = self.pass;
        let is_same = |it: &&mut Answer| it.outcome.verdict == WitnessVerdict::SameFile;
        let (mut same, mut others): (Vec<_>, Vec<_>) = self.kept.values_mut().partition(is_same);
        for answers in [&mut same, &mut others] {
            answers.sort_by_key(|it| it.asked);
        }
        let for_same = same.len().min(SAME_AGAIN_PER_PASS);
        let turns = (others.into_iter())
            .take(ASKED_AGAIN_PER_PASS - for_same)
            .chain(same);
        for answer in turns.take(ASKED_AGAIN_PER_PASS) {
            answer.is_due = true;
        }
    }

    /// What to do about all `questions` of one program and file together.
    fn next(&mut self, questions: &[Question]) -> Next {
        let may_ask = self.all.is_below(QUESTIONS_PER_PASS, TIME_PER_PASS);
        let may_ask_again = self.turns.is_below(TURNS_PER_PASS, TIME_FOR_TURNS);
        let (known, is_due) = self.known(questions);
        match known {
            Some(outcome) if !is_due => Next::Known(outcome),
            _ if may_ask || (is_due && may_ask_again) => Next::Ask,
            Some(outcome) => Next::Known(outcome),
            None => Next::Wait,
        }
    }

    /// The answer to all `questions` together if each has one, and whether it
    /// is the turn of one of them.
    fn known(&mut self, questions: &[Question]) -> (Option<WitnessOutcome>, bool) {
        let mut answers = Vec::new();
        for question in questions {
            if let Some(answer) = self.kept.get_mut(question) {
                answer.used = self.pass;
                answers.push(*answer);
            }
        }
        let is_due = answers.iter().any(|it| it.is_due);
        let is_complete = answers.len() == questions.len();
        let outcomes = answers.into_iter().map(|it| it.outcome);
        let decides = outcomes.max_by_key(|it| rank(it.verdict));
        (decides.filter(|_| is_complete), is_due)
    }

    /// The kernel was asked and it took so long. Returns what counts now: when
    /// it gave no answer this time, an earlier one stands.
    fn note(
        &mut self,
        questions: &[Question],
        outcome: WitnessOutcome,
        took: Duration,
    ) -> WitnessOutcome {
        let (known, is_due) = self.known(questions);
        self.all.add(took);
        if is_due {
            self.turns.add(took);
        }
        if matches!(outcome.verdict, WitnessVerdict::Failed(_))
            && let Some(earlier) = known
            && !matches!(earlier.verdict, WitnessVerdict::Failed(_))
        {
            for question in questions {
                if let Some(answer) = self.kept.get_mut(question) {
                    answer.is_due = false;
                    answer.asked = self.pass;
                }
            }
            return earlier;
        }
        for question in questions {
            // The file may have been copied between its opening and the reading
            // of its stamp. Not if its last change was before the pass began.
            if !question.file.is_settled(self.began) {
                self.kept.remove(question);
                continue;
            }
            let answer = Answer {
                outcome,
                asked: self.pass,
                used: self.pass,
                is_due: false,
            };
            self.kept.insert(*question, answer);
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
        self.all.asked = QUESTIONS_PER_PASS;
        self.turns.asked = TURNS_PER_PASS;
    }
}

#[cfg(test)]
mod tests;
