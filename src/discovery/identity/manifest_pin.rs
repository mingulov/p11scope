//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/identity.rs

use super::*;

/// Structural validation + open + size cap + identity match + executable-offset check.
/// Opens, identifies, and pins every object. Errors are aggregated so an
/// operator sees every stale or malformed target in one run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestStaleReason {
    OpenStale,
    IdentityMismatch,
}

impl ManifestStaleReason {
    pub fn label(self) -> &'static str {
        match self {
            Self::OpenStale => "open_stale",
            Self::IdentityMismatch => "identity_mismatch",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleManifestObject {
    pub object: u32,
    pub path: String,
    pub reason: ManifestStaleReason,
    pub(super) diagnostic: String,
}

impl StaleManifestObject {
    /// An object that was pinned and changed before the capture started.
    pub(crate) fn changed(object: u32, path: String) -> Self {
        Self {
            object,
            path,
            reason: ManifestStaleReason::IdentityMismatch,
            diagnostic: "the pinned file changed before attach".into(),
        }
    }

    pub fn diagnostic(&self) -> &str {
        &self.diagnostic
    }
}

#[derive(Debug, Clone)]
pub struct ManifestPinning {
    pub pins: PinnedObjects,
    pub stale: Vec<StaleManifestObject>,
    /// Per-object pin failures that must not abort siblings: each bad
    /// object becomes one gap (PARTIAL) while good pins continue.
    /// `Invalid` (structural) and whole-budget refusals stay `Err`.
    pub skipped: Vec<Skipped>,
    /// The manifest to use from here on: a place that may not get a hook
    /// stands as a record that says why.
    pub manifest: Manifest,
    /// One line per file that had such places.
    pub refused: Vec<Skipped>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestPinError {
    Invalid(Vec<String>),
    Fatal(Vec<String>),
}

impl ManifestPinError {
    pub fn problems(&self) -> &[String] {
        match self {
            Self::Invalid(problems) | Self::Fatal(problems) => problems,
        }
    }
}

pub(super) fn classify_locator_error(kind: std::io::ErrorKind) -> Option<ManifestStaleReason> {
    (kind == std::io::ErrorKind::NotFound).then_some(ManifestStaleReason::OpenStale)
}

pub(super) fn has_proc_root_component(path: &Path) -> bool {
    let mut stack = Vec::new();
    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                stack.pop();
            }
            Component::Normal(component) => {
                let process_root = stack.len() == 2 && stack[0] == "proc" && component == "root";
                let task_root = stack.len() == 4
                    && stack[0] == "proc"
                    && stack[2] == "task"
                    && component == "root";
                if process_root || task_root {
                    return true;
                }
                stack.push(component);
            }
            Component::Prefix(_) => return false,
        }
    }
    false
}

pub(super) fn retained_view_for_manifest_locator<'a>(
    path: &str,
    views: &'a [ProcessView],
) -> Result<Option<&'a ProcessView>, String> {
    let canonical = || {
        format!(
            "{path}: proc-root manifest locators must use canonical /proc/<pid>/root/<path> spelling"
        )
    };
    let raw_proc_root = has_proc_root_component(Path::new(path));
    let Some(normalized) = normalize_target_path(path) else {
        return Ok(None);
    };
    if raw_proc_root && path != normalized {
        return Err(canonical());
    }
    let Some(proc_path) = normalized.strip_prefix("/proc/") else {
        return if raw_proc_root {
            Err(canonical())
        } else {
            Ok(None)
        };
    };
    let components: Vec<_> = proc_path.split('/').collect();
    let Some(root) = components.iter().position(|component| *component == "root") else {
        return if raw_proc_root {
            Err(canonical())
        } else {
            Ok(None)
        };
    };
    if path != normalized || root != 1 || components.len() < 3 {
        return Err(canonical());
    }
    let pid = components[0].parse::<u32>().map_err(|_| canonical())?;
    if pid == 0 || components[0] != pid.to_string() {
        return Err(canonical());
    }
    if components[2..].iter().any(|component| component.is_empty())
        || components.get(2) == Some(&"proc")
    {
        return Err(canonical());
    }
    let mut matching = views.iter().filter(|view| view.pid() == pid);
    let Some(view) = matching.next() else {
        return Err(format!(
            "{path}: no exact retained process view exists for pid {pid}"
        ));
    };
    if matching.next().is_some() {
        return Err(format!(
            "{path}: more than one retained process view exists for pid {pid}"
        ));
    }
    Ok(Some(view))
}

pub(super) enum ManifestLocatorOpen {
    Opened(std::fs::File),
    Stale,
    Fatal(String),
}

pub(super) fn open_manifest_locator(path: &Path) -> ManifestLocatorOpen {
    match path.try_exists() {
        Ok(true) => {}
        Ok(false) => return ManifestLocatorOpen::Stale,
        Err(error) => {
            if classify_locator_error(error.kind()).is_some() {
                return ManifestLocatorOpen::Stale;
            }
            return ManifestLocatorOpen::Fatal(format!(
                "{}: cannot inspect the file locator now ({error})",
                path.display()
            ));
        }
    }
    match open_object(path) {
        Ok(file) => ManifestLocatorOpen::Opened(file),
        Err(error) => ManifestLocatorOpen::Fatal(format!(
            "{}: cannot open the file now ({error})",
            path.display()
        )),
    }
}

pub(super) fn identity_of_manifest(
    file: &std::fs::File,
    retained_mountinfo: Option<&str>,
    budget: &mut CaptureWorkBudget,
) -> Result<MappingFileKey, String> {
    match retained_mountinfo {
        Some(mountinfo) => identity_of_in_mountinfo(file, mountinfo, budget),
        None => identity_of(file, budget),
    }
}

/// Re-proves a loader pin for one mount-table lookup: the pinned
/// incarnation must still live in its pinned mount namespace. The
/// refusal names the trigger without naming the pid — finite and
/// path-free — and the caller keeps the first error text, so refused
/// files report exactly as before.
pub(super) fn verify_loader_pin(pin: &LoaderPid) -> Result<(), String> {
    pin.verify().map_err(|mismatch| {
        match mismatch {
            LoaderPidMismatch::ExitedOrReused => {
                "loader process exited or its pid was reused; mount lookup refused"
            }
            LoaderPidMismatch::NamespaceChanged => {
                "loader process left its mount namespace; mount lookup refused"
            }
        }
        .to_string()
    })
}

/// Resolves a learned file's mount through its loading process's mount
/// table: the observer's table never names a mount it cannot see (a
/// provider loaded from a private mount namespace), while the loader's
/// table names the exact mount the fd was opened through. The pin
/// captured at event time is re-proved before and after the lookup, so
/// a substituted process that merely sees the same mount is refused
/// rather than consulted: mount IDs are exact-matched within the
/// proven table only. An unreadable table, or a mount ID the loader's
/// table does not name, misses rather than misattributes. The read is
/// budgeted like every other mount-table read (paced: at most one per
/// learned staging that misses the observer's table, inside the
/// learned file/tick bounds), and identity parsing stays in this
/// module.
pub(super) fn identity_of_in_loader_table(
    file: &std::fs::File,
    pin: &LoaderPid,
    budget: &mut CaptureWorkBudget,
) -> Result<(MappingFileKey, String), String> {
    identity_of_in_loader_table_with_verifier(file, pin, budget, verify_loader_pin)
}

/// [`identity_of_in_loader_table`] with the pin check injected, so
/// tests script a loader that vanishes mid-lookup: production always
/// passes [`verify_loader_pin`].
pub(super) fn identity_of_in_loader_table_with_verifier(
    file: &std::fs::File,
    pin: &LoaderPid,
    budget: &mut CaptureWorkBudget,
    mut verify: impl FnMut(&LoaderPid) -> Result<(), String>,
) -> Result<(MappingFileKey, String), String> {
    verify(pin)?;
    // The table fd stays owned here: the read borrows it, so success
    // closes below and every refusal drops it at scope end — no path
    // leaks the descriptor past the lookup. The read strides like
    // every other mount-table read, and the resolution strides the
    // exact-id scan, so each credit stays bounded.
    let held = std::fs::File::open(format!("/proc/{}/mountinfo", pin.pid()))
        .map_err(|error| format!("cannot open loader mount table: {error}"))?;
    let text = read_mountinfo(&held, budget).map_err(|error| error.to_string())?;
    let key = identity_of_in_mountinfo(file, &text, budget)?;
    verify(pin)?;
    drop(held);
    Ok((key, text))
}

/// [`identity_of_manifest`] with the learned-file fallback: when the
/// retained (observer or view) table does not name the fd's mount and
/// the drain pinned the loader, one budgeted resolution through the
/// loader's table follows. Success returns the loader-resolved key;
/// any fallback failure keeps the first error text byte-for-byte, so
/// refused files report exactly as before. Any other first error, or
/// no loader pin, returns the first result untouched. The text is the
/// loader's table where that one names the mount: only it tells where
/// the file lies below an overlay.
pub(super) fn identity_with_loader_fallback(
    file: &std::fs::File,
    retained_mountinfo: Option<&str>,
    loader_pid: Option<LoaderPid>,
    budget: &mut CaptureWorkBudget,
) -> Result<(MappingFileKey, Option<String>), String> {
    let first = identity_of_manifest(file, retained_mountinfo, budget);
    match (&first, loader_pid) {
        (Err(error), Some(pin)) if is_missing_mount_id_error(error) => {
            match identity_of_in_loader_table(file, &pin, budget) {
                Ok((key, table)) => Ok((key, Some(table))),
                Err(_) => first.map(|key| (key, None)),
            }
        }
        _ => first.map(|key| (key, None)),
    }
}

/// Classifies only a locator that no longer resolves as deferred staleness. Every
/// opened object's remaining checks are fatal except an exact recorded-identity
/// mismatch; the caller may ignore either stale class only after a scan-opened
/// replacement is proven.
/// File one worker-proven pin from a manifest/prearm chain: acquire
/// with the caller's reason. A refusal returns the reason for the
/// caller's per-object gap; good pins continue. `Scratch` is
/// scan-path-only and never reaches here.
pub(super) fn file_proved_pin(
    proved: ProvedEntry,
    filing: &mut Filing,
) -> Result<Entry, DeferredReason> {
    let ProvedEntry { file, meta } = proved;
    match filing {
        Filing::Acquire(table, reason) => match table.acquire(file, &meta, *reason) {
            AcquireOutcome::Held(held) => Ok(Entry::from_held(meta, held)),
            AcquireOutcome::Deferred(reason) => Err(reason),
        },
        #[cfg(test)]
        Filing::Untracked => {
            let held = Held::for_test(Arc::new(file), meta.mapped);
            Ok(Entry::from_held(meta, held))
        }
        Filing::Scratch => {
            unreachable!("Filing::Scratch is scan-path-only");
        }
    }
}

/// The permanent per-object gap for a trusted refusal, the
/// next-tick wait gap for a learned one, or the one-shot terminal
/// gap for a one-shot count manifest. Manifest/prearm chains never
/// acquire as an admission site.
pub(super) fn trusted_refusal_gap(reason: DeferredReason) -> &'static str {
    match reason {
        DeferredReason::Trusted => crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_TRUSTED,
        DeferredReason::Learned => crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_LEARNED,
        DeferredReason::CountManifest => {
            crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_COUNT_MANIFEST
        }
        DeferredReason::CountManifestOneShot => {
            crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_COUNT_MANIFEST_ONESHOT
        }
        _ => {
            debug_assert!(
                false,
                "manifest/prearm chains only refuse trusted/learned/count inputs"
            );
            crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_TRUSTED
        }
    }
}

pub fn pin_manifest_objects_deferred(m: &Manifest) -> Result<ManifestPinning, ManifestPinError> {
    let mut budget = CaptureWorkBudget::default();
    pin_manifest_objects_deferred_in_views_with_budget(m, &[], &mut budget)
}

/// Pins manifest objects, binding canonical `/proc/<pid>/root/...` locators to the
/// exact process generation already retained from capture scope. Ordinary host
/// paths continue to resolve in the observer's filesystem view.
pub fn pin_manifest_objects_deferred_in_views(
    m: &Manifest,
    views: &[ProcessView],
) -> Result<ManifestPinning, ManifestPinError> {
    let mut budget = CaptureWorkBudget::default();
    pin_manifest_objects_deferred_in_views_with_budget(m, views, &mut budget)
}

pub fn pin_manifest_objects_deferred_in_views_with_budget(
    m: &Manifest,
    views: &[ProcessView],
    budget: &mut CaptureWorkBudget,
) -> Result<ManifestPinning, ManifestPinError> {
    pin_manifest_objects_deferred_in_views_with_probe(
        m,
        views,
        budget,
        &KernelSelfMappingProbe,
        0,
        0,
    )
}

/// [`pin_manifest_objects_deferred_in_views_with_budget`] with an injected
/// self-mapping probe, so unit tests can script the kernel side of a
/// pre-6.8 overlay split. Production always passes the kernel probe.
///
/// Test support: pins through an unbounded per-call table (one module
/// can file several pins, so no finite cap reproduces the old
/// never-refuse behavior). Production manifest pinning files through
/// the lane tables instead.
pub(crate) fn pin_manifest_objects_deferred_in_views_with_probe(
    m: &Manifest,
    views: &[ProcessView],
    budget: &mut CaptureWorkBudget,
    probe: &impl SelfMappingProbe,
    prior_objects: usize,
    prior_bytes: u64,
) -> Result<ManifestPinning, ManifestPinError> {
    // No lane table here (integration-test and probe callers): an
    // unbounded per-call table, so every object acquires exactly like
    // the old row-less path but through a row — one module can file
    // several pins, so no finite cap is exact. Trusted: the manifest
    // chain only refuses trusted/learned inputs.
    let mut table = HandleTable::new(usize::MAX);
    pin_manifest_objects_with_read_policy(
        m,
        views,
        budget,
        probe,
        false,
        prior_objects,
        prior_bytes,
        Filing::Acquire(table.filer(), DeferredReason::Trusted),
    )
}

/// [`pin_manifest_objects_deferred_in_views_with_probe`] with the filing
/// destination for each proven pin: trusted-input sites file `Acquire`
/// into their lane's table; `Scratch` is scan-path-only and files
/// `Untracked` here.
pub(crate) fn pin_manifest_objects_deferred_in_views_with_probe_and_filing(
    m: &Manifest,
    views: &[ProcessView],
    budget: &mut CaptureWorkBudget,
    probe: &impl SelfMappingProbe,
    prior_objects: usize,
    prior_bytes: u64,
    filing: Filing<'_>,
) -> Result<ManifestPinning, ManifestPinError> {
    pin_manifest_objects_with_read_policy(
        m,
        views,
        budget,
        probe,
        false,
        prior_objects,
        prior_bytes,
        filing,
    )
}

/// [`pin_manifest_objects_deferred_in_views_with_budget`] with the filing
/// destination for each proven pin (C1 trusted inputs, Phase 0).
pub(crate) fn pin_manifest_objects_deferred_in_views_with_budget_and_filing(
    m: &Manifest,
    views: &[ProcessView],
    budget: &mut CaptureWorkBudget,
    filing: Filing<'_>,
) -> Result<ManifestPinning, ManifestPinError> {
    pin_manifest_objects_deferred_in_views_with_probe_and_filing(
        m,
        views,
        budget,
        &KernelSelfMappingProbe,
        0,
        0,
        filing,
    )
}

/// [`pin_manifest_objects_deferred_in_views_with_prior`] with the filing
/// destination for each proven pin (C3 retained inputs, Phase 0).
pub(crate) fn pin_manifest_objects_deferred_in_views_with_prior_and_filing(
    m: &Manifest,
    views: &[ProcessView],
    budget: &mut CaptureWorkBudget,
    prior_objects: usize,
    prior_bytes: u64,
    filing: Filing<'_>,
) -> Result<ManifestPinning, ManifestPinError> {
    pin_manifest_objects_deferred_in_views_with_probe_and_filing(
        m,
        views,
        budget,
        &KernelSelfMappingProbe,
        prior_objects,
        prior_bytes,
        filing,
    )
}
