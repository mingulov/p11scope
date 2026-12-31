//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The question to the kernel whether files with the same bytes are one, and
//! what is reported when there is no answer.

use super::*;

/// Files with the same bytes to ask about. The known ones come first, in the order
/// in which they became known.
pub(super) struct Question {
    pub(super) sha256: String,
    pub(super) path: String,
    pub(super) files: Vec<Candidate>,
    /// How many of the known ones, all or none, were told apart before.
    pub(super) settled: usize,
}

impl Question {
    /// The files as they came, and for each the index of the first one that is the
    /// same file; else the row that it is not known.
    pub(super) fn answer(mut self) -> Result<(Vec<Candidate>, Vec<usize>), Skipped> {
        if let Some(first) = by_kernel_keys(&self.files) {
            return Ok((self.files, first));
        }
        match self.ask_kernel() {
            Ok(first) => {
                let files = self.files.iter().enumerate();
                let apart = files.filter(|(at, _)| first[*at] == *at);
                let apart = apart.map(|(_, it)| Arc::downgrade(it.file())).collect();
                with_seen(|seen| seen.note_apart(apart));
                Ok((self.files, first))
            }
            Err(why) => Err(no_answer_row(self.path, &why)),
        }
    }

    /// For every file the index of the first one that is the same file. Files that
    /// got no answer are not asked about again at once, but one that was not among
    /// them is: it gets its identity now, and that one stays.
    fn ask_kernel(&mut self) -> Result<Vec<usize>, String> {
        let mut order = self.order()?;
        let now = crate::clock::now();
        let waiting = with_seen(|seen| {
            let failed = seen.unanswered.get(&self.sha256)?;
            let was_asked = |it: &Candidate| failed.files.iter().any(|file| is_file(file, it));
            (now < failed.until && self.files.iter().all(was_asked)).then(|| failed.why.clone())
        });
        if let Some(why) = waiting {
            return Err(why);
        }
        let answer = again_at_once(|tries| {
            if tries > 0 {
                // One that was changed meanwhile can still be looked at.
                for file in &mut self.files {
                    file.stands = file.stands && file.name.stands();
                }
                order = self.order()?;
            }
            let (order, settled) = &order;
            let first = answer_of_kernel(self, order, *settled)?;
            Ok(as_they_came(order, &first))
        });
        with_seen(|seen| match &answer {
            Ok(_) => drop(seen.unanswered.remove(&self.sha256)),
            Err(why) => {
                let failed = Unanswered {
                    why: why.clone(),
                    until: now + ASK_AGAIN,
                    files: self
                        .files
                        .iter()
                        .map(|it| Arc::downgrade(it.file()))
                        .collect(),
                };
                seen.unanswered.retain(|_, failed| now < failed.until);
                seen.unanswered.insert(self.sha256.clone(), failed);
            }
        });
        answer
    }

    /// In which order the kernel gets the files, and how many are only looked at: a
    /// changed file can be looked at, not hooked. The order is for the kernel only:
    /// which file is kept must not depend on it.
    fn order(&self) -> Result<(Vec<usize>, usize), NoAnswer> {
        let mut order: Vec<usize> = (0..self.files.len()).collect();
        let mut settled = self.settled;
        if settled == 0 {
            order.sort_by_key(|at| self.files[*at].stands);
            settled = self.files.iter().filter(|it| !it.stands).count();
        }
        // Two that are only looked at are not compared with each other.
        if self.settled == 0 && settled > 1 || settled == self.files.len() {
            return Err(NoAnswer::for_good(
                "more than one of them was changed since",
            ));
        }
        Ok((order, settled))
    }
}

/// Why the kernel did not answer.
pub(super) struct NoAnswer {
    why: String,
    /// It can answer a moment later.
    is_short: bool,
}

impl NoAnswer {
    fn for_good(why: impl Into<String>) -> Self {
        Self {
            why: why.into(),
            is_short: false,
        }
    }

    fn short(why: impl Into<String>) -> Self {
        Self {
            why: why.into(),
            is_short: true,
        }
    }
}

impl From<NoAnswer> for String {
    fn from(it: NoAnswer) -> Self {
        it.why
    }
}

/// How often one question is asked before it counts as not answered.
pub(in crate::discovery::identity) const TRIES: usize = 3;

/// Asks again at once, without waiting, after a failure that can be over by then.
/// Files without an answer get an identity each, and an answer after that one makes
/// them one file no more. `ask` gets the number of tries before.
pub(super) fn again_at_once<R>(
    mut ask: impl FnMut(usize) -> Result<R, NoAnswer>,
) -> Result<R, String> {
    let mut tries = 0;
    loop {
        let answer = ask(tries);
        tries += 1;
        match answer {
            Err(failed) if failed.is_short && tries < TRIES => {}
            answer => return answer.map_err(String::from),
        }
    }
}

/// Files that got no answer, why, and when the kernel is asked about them again.
pub(super) struct Unanswered {
    why: String,
    until: Instant,
    files: Vec<Weak<std::fs::File>>,
}

fn is_file(file: &Weak<std::fs::File>, candidate: &Candidate) -> bool {
    std::ptr::eq(file.as_ptr(), Arc::as_ptr(candidate.file()))
}

/// The answer about files that were put in this `order`, for the files as they
/// were before.
fn as_they_came(order: &[usize], first: &[usize]) -> Vec<usize> {
    let mut result = vec![0; order.len()];
    for (place, at) in order.iter().enumerate() {
        let group = first
            .iter()
            .zip(order)
            .filter(|(it, _)| **it == first[place]);
        result[*at] = group.map(|(_, at)| *at).min().unwrap_or(*at);
    }
    result
}

/// The answer where the kernel named every one of the files already.
fn by_kernel_keys(files: &[Candidate]) -> Option<Vec<usize>> {
    let keys = files
        .iter()
        .map(|it| it.name.kernel.get(it.file()))
        .collect::<Option<Vec<_>>>()?;
    let first = |own: &KernelFile| {
        for (at, other) in keys.iter().enumerate() {
            if std::ptr::eq(own, other) || own.is_same(other)? {
                return Some(at);
            }
        }
        None
    };
    keys.iter().map(first).collect()
}

/// Whether the numbers leave it open that two of the files are one. Where the
/// numbers repeat, no maps row names one file, so files stay apart there.
pub(super) fn numbers_leave_it_open(candidates: &[Candidate]) -> bool {
    if candidates.iter().any(|it| it.name.overlay) {
        return true;
    }
    let files = candidates.iter().map(|it| OpenedFile::of(&**it.file()));
    let files: Vec<_> = files.collect();
    files.iter().enumerate().any(|(at, one)| {
        files[at + 1..]
            .iter()
            .any(|other| one.numbers_agree(other) && one.sameness(other) == Sameness::CannotTell)
    }) && candidates.iter().all(|it| stat_names_the_bytes(it.file()))
}

/// Files with the same bytes, of which at least one is in `pinned`, whose numbers
/// do not say whether they are one, and that are not known to be apart.
pub(super) fn may_be_one_file(pinned: &PinnedObjects) -> Vec<Question> {
    let mut by_digest: BTreeMap<&str, Vec<(Option<PinnedObjectId>, &Entry)>> = BTreeMap::new();
    for (id, entry) in &pinned.by_id {
        if entry.can_have_names() {
            let files = by_digest.entry(&entry.sha256).or_default();
            files.push((Some(*id), entry));
        }
    }
    by_digest
        .into_values()
        .filter_map(|it| about(&it))
        .collect()
}

/// The question about the known files with the bytes of `asked` and `asked`, which
/// have the same bytes. `None` when there is nothing to ask.
pub(super) fn about(asked: &[(Option<PinnedObjectId>, &Entry)]) -> Option<Question> {
    let (_, any) = asked.first()?;
    let known = with_seen(|seen| seen.known(&any.sha256));
    // One that is another known one by a late answer is asked about no more.
    let is_first = |names: &&Names| with_seen(|seen| seen.told_late(names, &[1])).is_empty();
    let mut files: Vec<_> = known
        .iter()
        .filter(is_first)
        .filter_map(|names| Candidate::known(names.clone()))
        .collect();
    let apart =
        files.len() < 2 || with_seen(|seen| seen.are_apart(files.iter().map(Candidate::file)));
    let settled = if apart { files.len() } else { 0 };
    files.extend(asked.iter().filter_map(|(id, entry)| {
        let is_known = known.iter().any(|names| names.is(&entry.names));
        (!is_known).then(|| Candidate::of(entry, *id))
    }));
    let is_open = files.len() >= 2 && files.len() > settled && numbers_leave_it_open(&files);
    is_open.then(|| Question {
        sha256: any.sha256.clone(),
        path: any.path.clone(),
        files,
        settled,
    })
}

fn answer_of_kernel(
    question: &Question,
    order: &[usize],
    settled: usize,
) -> Result<Vec<usize>, NoAnswer> {
    let files: Vec<&Candidate> = order.iter().map(|at| &question.files[*at]).collect();
    // A hook that is safe on this kernel also needs fewer rights than one that is not.
    let opened: Vec<&std::fs::File> = files
        .iter()
        .map(|it| {
            let file = it.file().as_ref();
            it.name.kernel.below().for_link(file).unwrap_or(file)
        })
        .collect();
    let hooked = &files[settled..];
    first_of_each(&question.sha256, &opened, settled, || {
        hooked.iter().all(|it| it.name.stands())
    })
}

/// The one place that asks: for every file the index of the first one that is
/// the same. The first `settled` ones are only looked at. A hook on a file that
/// does not `stand` afterwards may have gone into a changed copy, which proves
/// nothing.
#[cfg_attr(
    not(test),
    expect(unused_variables, reason = "a test scripts answers by digest")
)]
pub(super) fn first_of_each(
    sha256: &str,
    files: &[&std::fs::File],
    settled: usize,
    stand: impl Fn() -> bool,
) -> Result<Vec<usize>, NoAnswer> {
    if with_seen(|seen| seen.must_not_ask) {
        return Err(NoAnswer::for_good(KERNEL_NOT_ASKED));
    }
    #[cfg(test)]
    if let Some(answer) = with_seen(|seen| {
        seen.questions += 1;
        let answer = seen.script;
        if let Some(ScriptedAnswer::OneFileAfterFailures(left @ 1..)) = &mut seen.script {
            *left -= 1;
        }
        answer
    }) {
        return match answer {
            ScriptedAnswer::OneFileAfterFailures(1..) => {
                touch_for_test();
                Err(NoAnswer::short("scripted"))
            }
            ScriptedAnswer::OneFileAfterFailures(0) if !stand() => {
                Err(NoAnswer::short("one of them changed just now"))
            }
            ScriptedAnswer::Apart => Ok((0..files.len()).collect()),
            ScriptedAnswer::Unavailable(unknown) if unknown == sha256 => {
                Err(NoAnswer::for_good("scripted"))
            }
            _ => Ok(vec![0; files.len()]),
        };
    }
    let first = scopekit_uprobe_multi::first_same_file(files, settled);
    let first = first.map_err(|error| NoAnswer {
        why: error.to_string(),
        is_short: scopekit_uprobe_multi::can_answer_a_moment_later(&error),
    })?;
    if first.iter().any(|at| *at != 0) && !stand() {
        return Err(NoAnswer::short("one of them changed just now"));
    }
    Ok(first)
}

pub(in crate::discovery::identity) const KERNEL_NOT_ASKED: &str =
    "--identity-backend userspace does not ask it";

pub(super) fn no_answer_row(path: String, why: &str) -> Skipped {
    Skipped {
        subject: path,
        reason: format!(
            "{NO_ANSWER} ({why}); each is watched on its own, and a call may be counted at more \
             than one of them"
        ),
    }
}

/// The row about a file that is the same as the one at `first`, where both have
/// an identity and hooks already.
pub(super) fn told_late_row(path: String, first: &str) -> Skipped {
    Skipped {
        subject: path,
        reason: format!("{TOLD_LATE} {first}; totals can count its calls twice"),
    }
}

/// The row about a file that passes for another one.
pub(super) fn taken_for_one_row(path: &str) -> Skipped {
    Skipped {
        subject: path.into(),
        reason: format!(
            "{NO_ANSWER}; they are taken for one, and a call through the other one is missing if \
             they are two"
        ),
    }
}
