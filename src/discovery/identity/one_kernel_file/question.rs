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
    pub(super) fn answer(self) -> Result<(Vec<Candidate>, Vec<usize>), Skipped> {
        if let Some(first) = by_kernel_keys(&self.files) {
            return Ok((self.files, first));
        }
        // A changed file can be looked at, not hooked. The order is for the kernel
        // only: which file is kept must not depend on it.
        let mut order: Vec<usize> = (0..self.files.len()).collect();
        let mut settled = self.settled;
        if settled == 0 {
            order.sort_by_key(|at| self.files[*at].stands);
            settled = self.files.iter().filter(|it| !it.stands).count();
        }
        // Two that are only looked at are not compared with each other.
        let answer = if self.settled == 0 && settled > 1 || settled == self.files.len() {
            Err("more than one of them was changed since".into())
        } else {
            ask_kernel(&self, &order, settled)
        };
        match answer {
            Ok(first) => {
                let first = as_they_came(&order, &first);
                let files = self.files.iter().enumerate();
                let apart = files.filter(|(at, _)| first[*at] == *at);
                let apart = apart.map(|(_, it)| Arc::downgrade(it.file())).collect();
                with_seen(|seen| seen.note_apart(apart));
                Ok((self.files, first))
            }
            Err(why) => Err(no_answer_row(self.path, &why)),
        }
    }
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
    let mut by_digest: BTreeMap<&str, Vec<PinnedObjectId>> = BTreeMap::new();
    for (id, entry) in &pinned.by_id {
        if entry.can_have_names() {
            by_digest.entry(&entry.sha256).or_default().push(*id);
        }
    }
    let mut questions = Vec::new();
    for (sha256, ids) in by_digest {
        let known = with_seen(|seen| seen.known(sha256));
        // One that is another known one by a late answer is asked about no more.
        let is_first = |names: &&Names| !with_seen(|seen| seen.is_told_late(names, &[1]));
        let mut files: Vec<_> = known
            .iter()
            .filter(is_first)
            .filter_map(|names| Candidate::known(names.clone()))
            .collect();
        let apart =
            files.len() < 2 || with_seen(|seen| seen.are_apart(files.iter().map(Candidate::file)));
        let settled = if apart { files.len() } else { 0 };
        files.extend(ids.iter().filter_map(|id| {
            let entry = &pinned.by_id[id];
            let is_known = known.iter().any(|names| names.is(&entry.names));
            (!is_known).then(|| Candidate::of(entry, Some(*id)))
        }));
        if files.len() >= 2 && files.len() > settled && numbers_leave_it_open(&files) {
            questions.push(Question {
                sha256: sha256.to_string(),
                path: pinned.by_id[&ids[0]].path.clone(),
                files,
                settled,
            });
        }
    }
    questions
}

/// For every file the index of the first one that is the same file. Files that
/// got no answer are not asked about again at once.
fn ask_kernel(question: &Question, order: &[usize], settled: usize) -> Result<Vec<usize>, String> {
    let now = crate::clock::now();
    let waiting = with_seen(|seen| seen.unanswered.get(&question.sha256).cloned());
    if let Some((why, until)) = waiting
        && now < until
    {
        return Err(why);
    }
    let answer = answer_of_kernel(question, order, settled);
    with_seen(|seen| match &answer {
        Ok(_) => drop(seen.unanswered.remove(&question.sha256)),
        Err(why) => {
            let until = now + ASK_AGAIN;
            let unanswered = &mut seen.unanswered;
            unanswered.retain(|_, (_, until)| now < *until);
            unanswered.insert(question.sha256.clone(), (why.clone(), until));
        }
    });
    answer
}

fn answer_of_kernel(
    question: &Question,
    order: &[usize],
    settled: usize,
) -> Result<Vec<usize>, String> {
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
) -> Result<Vec<usize>, String> {
    if with_seen(|seen| seen.must_not_ask) {
        return Err(KERNEL_NOT_ASKED.into());
    }
    #[cfg(test)]
    if let Some(answer) = with_seen(|seen| {
        seen.questions += 1;
        seen.script
    }) {
        return match answer {
            ScriptedAnswer::Apart => Ok((0..files.len()).collect()),
            ScriptedAnswer::Unavailable(unknown) if unknown == sha256 => Err("scripted".into()),
            _ => Ok(vec![0; files.len()]),
        };
    }
    let first = scopekit_uprobe_multi::first_same_file(files, settled);
    let first = first.map_err(|error| error.to_string())?;
    if first.iter().any(|at| *at != 0) && !stand() {
        return Err("one of them changed just now".into());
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
