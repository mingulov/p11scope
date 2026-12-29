//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Which way p11scope sets its hooks. This is the only place that decides it, and
//! the only one that decides whether a failed start is tried the other way: for
//! every command and for `doctor`.
//!
//! There are two ways. A uprobe-multi link carries the hooks of a whole library
//! and is fast. Single hooks, one for each function, work where links do not, but
//! each takes about 50 ms to remove. The programs in the kernel are loaded for
//! one of them, so a session has one way from its start to its end. (The probes
//! that find libraries are always for one process: see
//! [`dynamic_multi_links`](super::dynamic_multi_links).)

use super::*;

/// What the hooks of a capture may fire for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HookScope {
    Process,
    Cgroup,
    System,
}

impl HookScope {
    pub(crate) fn of(scope: &Scope) -> Self {
        match scope {
            Scope::Pid(_) => Self::Process,
            Scope::Cgroup { .. } => Self::Cgroup,
            Scope::System => Self::System,
        }
    }
}

/// The way of one session, and why it is this one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AttachWay {
    selection: BackendSelection,
    scope: HookScope,
    backend: AttachBackend,
    fallback: Option<String>,
}

impl AttachWay {
    /// The first way to try. `host` is the proof that this kernel makes a link at
    /// all, which every capture needs. `files` says why a link cannot be set on
    /// some file that is to be hooked; only `auto` asks. With `multi` such a file
    /// gets no hooks, and the report names it; so it is with `auto` for a user who
    /// may not set single hooks, or he would get no calls at all.
    pub(crate) fn choose(
        host: MultiHostVerdict,
        selection: BackendSelection,
        scope: HookScope,
        files: impl FnOnce() -> std::result::Result<(), String>,
    ) -> Result<Self> {
        host?;
        crate::discovery::identity::hold_root_without_mounts();
        let may_set_singles = scopekit_uprobe_multi::may_set_single_hooks;
        Self::choose_with(selection, scope, kernel_multi_pid_filter, || {
            unless_nothing_is_better(files(), may_set_singles)
        })
    }

    fn choose_with(
        selection: BackendSelection,
        scope: HookScope,
        pid_filter: impl FnOnce() -> std::result::Result<(), String>,
        files: impl FnOnce() -> std::result::Result<(), String>,
    ) -> Result<Self> {
        // Links for one process name it, so that no other process carries a
        // breakpoint. They never name all processes instead.
        let filter = || match scope {
            HookScope::Process => pid_filter(),
            HookScope::Cgroup | HookScope::System => Ok(()),
        };
        let (backend, fallback) = match selection {
            BackendSelection::Singles => (AttachBackend::Singles, None),
            BackendSelection::Multi => {
                filter().map_err(|reason| {
                    anyhow!(
                        "--attach-backend multi under --pid needs a proven kernel uprobe-multi \
                         pid filter (links never name pid 0): {reason}"
                    )
                })?;
                (AttachBackend::Multi, None)
            }
            BackendSelection::Auto => {
                let refusal = filter()
                    .map_err(|reason| {
                        format!(
                            "uprobe-multi under --pid needs a proven kernel pid filter: {reason}"
                        )
                    })
                    .and_then(|()| files())
                    .err();
                match refusal {
                    None => (AttachBackend::Multi, None),
                    Some(reason) => (AttachBackend::Singles, Some(reason)),
                }
            }
        };
        Ok(Self {
            selection,
            scope,
            backend,
            fallback,
        })
    }

    /// The way for a check of `doctor`: what `auto` takes. Where this kernel does
    /// not prove that it makes links, a capture refuses; `doctor` says so, and goes
    /// on with single hooks to find out what else is missing.
    pub(crate) fn choose_to_diagnose(scope: &Scope) -> Result<Self> {
        let hook_scope = HookScope::of(scope);
        match require_multi_capable_host() {
            Ok(host) => Self::choose(Ok(host), BackendSelection::Auto, hook_scope, || {
                files_can_be_linked(scope, None)
            }),
            Err(_) => Ok(Self {
                selection: BackendSelection::Auto,
                scope: hook_scope,
                backend: AttachBackend::Singles,
                fallback: None,
            }),
        }
    }

    /// Runs `start` this way and, if [`after_failure`](Self::after_failure) says
    /// so, once more the other way. Returns the way that worked too.
    pub(crate) fn start<T>(self, mut start: impl FnMut(&Self) -> Result<T>) -> Result<(T, Self)> {
        let mut way = self;
        loop {
            // What a failed start had set up is gone when it returns.
            match start(&way) {
                Ok(started) => return Ok((started, way)),
                Err(error) => match way.after_failure(&error) {
                    Some(next) => way = next,
                    None => return Err(way.explain(error)),
                },
            }
        }
    }

    /// The way to try after this one failed with `error`: single hooks, if `auto`
    /// chose links and what failed is a step that only links need. Any other
    /// failure would come again. What was set up before must be gone first.
    pub(crate) fn after_failure(&self, error: &anyhow::Error) -> Option<Self> {
        if self.selection != BackendSelection::Auto || self.backend != AttachBackend::Multi {
            return None;
        }
        // Without the context of the error, which can name a file.
        let step = if let Some(link) = error.downcast_ref::<BackendFallbackRequired>() {
            link.to_string()
        } else {
            let load = error.downcast_ref::<LoadingForMulti>()?;
            let errno = error.chain().find_map(|cause| {
                let error = cause.downcast_ref::<io::Error>()?;
                error.raw_os_error()
            });
            match errno {
                // Missing rights are missing for both ways.
                Some(libc::EPERM) => return None,
                Some(errno) => format!("{load}: {}", io::Error::from_raw_os_error(errno)),
                None => load.to_string(),
            }
        };
        Some(Self {
            backend: AttachBackend::Singles,
            fallback: Some(format!("the uprobe-multi attach failed: {step}")),
            ..self.clone()
        })
    }

    /// `error`, with why this way was tried at all.
    fn explain(&self, error: anyhow::Error) -> anyhow::Error {
        match &self.fallback {
            Some(reason) => error.context(format!("with single hooks, because {reason}")),
            None => error,
        }
    }

    pub(crate) fn backend(&self) -> AttachBackend {
        self.backend
    }

    /// Why `auto` runs single hooks.
    pub(crate) fn fallback(&self) -> Option<&str> {
        self.fallback.as_deref()
    }

    /// The operator's choice, as it is written.
    pub(crate) fn selection(&self) -> &'static str {
        match self.selection {
            BackendSelection::Auto => "auto",
            BackendSelection::Multi => "multi",
            BackendSelection::Singles => "singles",
        }
    }

    pub(crate) fn mechanism(&self) -> &'static str {
        match self.backend {
            AttachBackend::Multi => "uprobe-multi",
            AttachBackend::Singles => "per-offset",
        }
    }

    /// What keeps programs out that are not to be watched. The program in the
    /// kernel always checks; for one process the kernel does not even run it for
    /// others: a link names the process, a single hook is bound to its task.
    /// None with `--system`, where nobody is kept out.
    pub(crate) fn scope_filter(&self) -> Option<&'static str> {
        match (self.scope, self.backend) {
            (HookScope::Process, AttachBackend::Multi) => Some("kernel-pid+bpf"),
            (HookScope::Process, AttachBackend::Singles) => Some("perf-task+bpf"),
            (HookScope::Cgroup, _) => Some("bpf-cgroup"),
            (HookScope::System, _) => None,
        }
    }

    /// Forced single hooks for all processes.
    #[cfg(test)]
    pub(crate) fn singles() -> Self {
        let selection = BackendSelection::Singles;
        Self::given(selection, HookScope::System, AttachBackend::Singles, None)
    }

    /// The way of a session that a test sets up without choosing.
    #[cfg(test)]
    pub(crate) fn for_test(backend: AttachBackend, scope: &Scope) -> Self {
        Self::given(BackendSelection::Auto, HookScope::of(scope), backend, None)
    }

    #[cfg(test)]
    pub(crate) fn given(
        selection: BackendSelection,
        scope: HookScope,
        backend: AttachBackend,
        fallback: Option<&str>,
    ) -> Self {
        Self {
            selection,
            scope,
            backend,
            fallback: fallback.map(str::to_owned),
        }
    }
}

/// A file that cannot be linked is a reason for single hooks only where they work.
fn unless_nothing_is_better(
    files: std::result::Result<(), String>,
    may_set_singles: impl FnOnce() -> bool,
) -> std::result::Result<(), String> {
    files.or_else(|reason| match may_set_singles() {
        true => Err(reason),
        false => Ok(()),
    })
}

/// Why a link cannot be set on a file that the processes of `scope` use now, or that
/// `started` is about to use. It is for a capture that does not know all its
/// libraries yet, and asks what each hook would ask. With `--system` a file that
/// cannot be linked is left out and named, and does not make all others slow.
pub(crate) fn files_can_be_linked(
    scope: &Scope,
    started: Option<&crate::run::OwnedChild>,
) -> std::result::Result<(), String> {
    host_btf::tell_whether_links_keep_their_file();
    if matches!(scope, Scope::System) || scopekit_uprobe_multi::do_links_keep_their_file() {
        return Ok(());
    }
    let mut check = crate::discovery::identity::LinkCheck::default();
    // Until it is released, its process is still p11scope.
    if let Some(child) = started {
        return match child.prepared_executable() {
            Some(program) => program
                .files()
                .into_iter()
                .try_for_each(|file| check.file(file, None)),
            // A script: most are run by a program next to this one.
            None => std::fs::File::open("/bin/sh").map_or(Ok(()), |it| check.file(&it, None)),
        };
    }
    let (pids, _) = crate::discovery::engine::scope_pids(scope);
    pids.into_iter().try_for_each(|pid| check.process(pid))
}

/// Marks the failure of a step that only links need: loading a program for them.
#[derive(Debug)]
pub(crate) struct LoadingForMulti(pub(crate) String);

impl std::fmt::Display for LoadingForMulti {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "loading {} for multi attach", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Answer = std::result::Result<(), String>;

    fn never() -> Answer {
        panic!("asked")
    }

    fn refused() -> Answer {
        Err("own=1".into())
    }

    fn choose(
        selection: BackendSelection,
        scope: HookScope,
        pid_filter: fn() -> Answer,
        files: fn() -> Answer,
    ) -> Result<AttachWay> {
        AttachWay::choose_with(selection, scope, pid_filter, files)
    }

    #[test]
    fn a_chosen_way_is_taken_or_refused_but_never_replaced() {
        use BackendSelection::{Multi, Singles};
        for scope in [HookScope::Process, HookScope::Cgroup, HookScope::System] {
            let way = choose(Singles, scope, never, never).unwrap();
            assert_eq!(
                (way.backend(), way.fallback()),
                (AttachBackend::Singles, None)
            );
        }
        for scope in [HookScope::Cgroup, HookScope::System] {
            let way = choose(Multi, scope, never, never).unwrap();
            assert_eq!(
                (way.backend(), way.fallback()),
                (AttachBackend::Multi, None)
            );
        }
        let way = choose(Multi, HookScope::Process, || Ok(()), never).unwrap();
        assert_eq!(way.backend(), AttachBackend::Multi);
        assert!(way.after_failure(&link_failure()).is_none());
        let error = choose(Multi, HookScope::Process, refused, never).unwrap_err();
        let error = error.to_string();
        assert!(error.contains("pid filter") && error.contains("own=1"));
    }

    #[test]
    fn a_kernel_that_makes_no_links_is_refused_whatever_is_chosen() {
        for selection in [
            BackendSelection::Auto,
            BackendSelection::Multi,
            BackendSelection::Singles,
        ] {
            for errno in [libc::EOPNOTSUPP, libc::EPERM, libc::EINVAL] {
                let refusal = MultiHostRefusal::for_test(MultiHostStage::SelfLink, Some(errno));
                let error = AttachWay::choose(Err(refusal), selection, HookScope::System, never)
                    .unwrap_err();
                assert_eq!(error.downcast_ref::<MultiHostRefusal>(), Some(&refusal));
            }
        }
    }

    #[test]
    fn a_start_is_tried_once_more_and_says_which_way_worked() {
        let auto = || choose(BackendSelection::Auto, HookScope::System, never, || Ok(())).unwrap();
        let mut tried = Vec::new();
        let (_, way) = auto()
            .start(|way| {
                tried.push(way.backend());
                match way.backend() {
                    AttachBackend::Multi => Err(link_failure()),
                    AttachBackend::Singles => Ok(()),
                }
            })
            .unwrap();
        assert_eq!(tried, [AttachBackend::Multi, AttachBackend::Singles]);
        assert_eq!(way.mechanism(), "per-offset");
        for (way, errors) in [
            (auto(), 2),
            (
                choose(BackendSelection::Multi, HookScope::System, never, never).unwrap(),
                1,
            ),
            (AttachWay::singles(), 1),
        ] {
            let mut starts = 0;
            let outcome = way.start(|_| {
                starts += 1;
                Err::<(), _>(link_failure())
            });
            assert!(outcome.is_err());
            assert_eq!(starts, errors);
        }
    }

    #[test]
    fn auto_takes_links_unless_the_filter_or_a_file_speaks_against_them() {
        use BackendSelection::Auto;
        let way = choose(Auto, HookScope::Process, || Ok(()), || Ok(())).unwrap();
        assert_eq!(
            (way.backend(), way.fallback()),
            (AttachBackend::Multi, None)
        );
        // Only links for one process need the filter.
        let way = choose(Auto, HookScope::System, never, || Ok(())).unwrap();
        assert_eq!(way.backend(), AttachBackend::Multi);
        let way = choose(Auto, HookScope::Process, refused, never).unwrap();
        assert_eq!(way.backend(), AttachBackend::Singles);
        let reason = way.fallback().unwrap();
        assert!(reason.contains("pid filter") && reason.contains("own=1"));
        for scope in [HookScope::Process, HookScope::Cgroup, HookScope::System] {
            let way = choose(Auto, scope, || Ok(()), || Err("on an overlay".into())).unwrap();
            assert_eq!(way.backend(), AttachBackend::Singles);
            assert_eq!(way.fallback(), Some("on an overlay"));
        }
    }

    /// Else a user without `CAP_SYS_ADMIN` lost the calls of all libraries because
    /// one file, often the C library, was out of reach.
    #[test]
    fn a_file_that_cannot_be_linked_does_not_lead_to_hooks_that_are_forbidden() {
        let reason = || Err("on an overlay".to_owned());
        assert_eq!(unless_nothing_is_better(reason(), || true), reason());
        assert_eq!(unless_nothing_is_better(reason(), || false), Ok(()));
        assert_eq!(unless_nothing_is_better(Ok(()), || panic!("asked")), Ok(()));
    }

    fn link_failure() -> anyhow::Error {
        let error = io::Error::from_raw_os_error(libc::EOPNOTSUPP);
        anyhow::Error::from(BackendFallbackRequired::unsupported(error)).context("/a/library.so")
    }

    fn load_failure(errno: i32) -> anyhow::Error {
        anyhow::Error::from(io::Error::from_raw_os_error(errno))
            .context(LoadingForMulti("p11_entry".into()))
            .context("setting up")
    }

    #[test]
    fn only_what_links_alone_need_is_tried_again_and_once() {
        let way = choose(BackendSelection::Auto, HookScope::Cgroup, never, || Ok(())).unwrap();
        for (error, named) in [
            (link_failure(), "unsupported"),
            (load_failure(libc::EINVAL), "p11_entry"),
        ] {
            let second = way.after_failure(&error).unwrap();
            assert_eq!(second.backend(), AttachBackend::Singles);
            let reason = second.fallback().unwrap();
            assert!(reason.contains(named) && !reason.contains("library.so"));
            // The report still says what was asked for, and for whom.
            assert_eq!(second.selection(), "auto");
            assert_eq!(second.scope_filter(), Some("bpf-cgroup"));
            assert!(second.after_failure(&error).is_none(), "once");
            let told = format!("{:#}", second.explain(anyhow!("no memory")));
            assert!(told.contains(named) && told.contains("no memory"));
        }
        assert!(way.after_failure(&load_failure(libc::EPERM)).is_none());
        assert!(way.after_failure(&anyhow!("a map is missing")).is_none());
    }

    #[test]
    fn the_report_says_what_keeps_other_programs_out() {
        use AttachBackend::{Multi, Singles};
        for (scope, backend, filter) in [
            (HookScope::Process, Multi, Some("kernel-pid+bpf")),
            (HookScope::Process, Singles, Some("perf-task+bpf")),
            (HookScope::Cgroup, Multi, Some("bpf-cgroup")),
            (HookScope::Cgroup, Singles, Some("bpf-cgroup")),
            (HookScope::System, Multi, None),
            (HookScope::System, Singles, None),
        ] {
            let way = AttachWay::given(BackendSelection::Auto, scope, backend, None);
            assert_eq!(way.scope_filter(), filter);
        }
    }
}
