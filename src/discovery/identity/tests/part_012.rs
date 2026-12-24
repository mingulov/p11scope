
    #[test]
    fn budget_exhausted_pin_failure_waits_instead_of_refusing() {
        let view = ProcessView::open(ProcessViewId::for_test(9), std::process::id()).unwrap();
        let (path, key) = maps_libc_line(std::process::id());
        let mut module = module(key);
        module.path = path;
        let raw = RawObjectInstance::scanned(&module, key, &module.path).unwrap();
        let mut mounts = MountTableCache::default();
        // Healable exhaustion: a live cap already spent (the next pass
        // brings a fresh budget), not a zero cap that can never admit.
        let mut budget = CaptureWorkBudget::with_work_ceiling(1);
        assert!(budget.charge(1));
        let outcome = pin_scanned_object(
            &view,
            raw,
            None,
            None,
            &|_| Err("test pinned identity never runs on a stopped budget".into()),
            &mut mounts,
            &mut budget,
        );
        assert!(
            matches!(outcome, Err(PinOutcome::Wait { .. })),
            "budget exhaustion must wait (it would reject a live key): {:?}",
            outcome.as_ref().map(|_| ()),
        );
    }

    /// Pre-copy-up consumer twin (finding 2): a pre-copy-up pin whose
    /// mount-table read meets a healable budget stop waits with that
    /// stop's exact cause (17:27 I3) — it never files ordinary
    /// unreadable evidence. One row per stop; the read is one-shot (an
    /// ungranted view), so every stop arrives as the wrapped
    /// mount-table error.
    #[test]
    fn pre_copy_up_mountinfo_stop_waits_with_its_exact_cause() {
        let view = ProcessView::open(ProcessViewId::for_test(21), std::process::id()).unwrap();
        let (path, key) = maps_libc_line(std::process::id());
        let spent_work = || {
            let mut budget = CaptureWorkBudget::with_work_ceiling(1);
            assert!(budget.charge(1));
            budget
        };
        let tiny_io = || {
            CaptureWorkBudget::new(crate::discovery::scan::ScanLimits {
                per_object_bytes: u64::MAX,
                total_bytes: 20,
            })
        };
        let past_deadline = || {
            let mut budget = CaptureWorkBudget::default();
            budget.set_deadline(Some(1));
            budget
        };
        let latched = |reason: &'static str| {
            let mut budget = CaptureWorkBudget::default();
            budget.pass_owner().set_scan_stop(reason);
            budget
        };
        // (site, budget, stop, cause, wrapped): the I/O ceiling trips
        // inside the table read itself (the proof steps charge no window
        // I/O), so it arrives wrapped; every other stop trips a proof
        // step first and arrives bare.
        let sites: Vec<(&str, CaptureWorkBudget, &str, WaitCause, bool)> = vec![
            (
                "work ceiling",
                spent_work(),
                WORK_CEILING_REASON,
                WaitCause::WorkCeiling,
                false,
            ),
            (
                "io ceiling",
                tiny_io(),
                IO_CEILING_REASON,
                WaitCause::IoCeiling,
                true,
            ),
            (
                "deadline",
                past_deadline(),
                SCAN_DEADLINE_REASON,
                WaitCause::Deadline,
                false,
            ),
            (
                "clock",
                latched(SCAN_CLOCK_REASON),
                SCAN_CLOCK_REASON,
                WaitCause::ClockUnavailable,
                false,
            ),
            (
                "table window",
                latched(TABLE_WINDOW_CEILING_REASON),
                TABLE_WINDOW_CEILING_REASON,
                WaitCause::TableWindowCeiling,
                false,
            ),
            (
                "interface window",
                latched(INTERFACE_WINDOW_CEILING_REASON),
                INTERFACE_WINDOW_CEILING_REASON,
                WaitCause::InterfaceWindowCeiling,
                false,
            ),
        ];
        for (site, mut budget, stop, cause, wrapped) in sites {
            let mut module = module(key);
            module.path = path.clone();
            module.pre_copy_up = Some(0);
            let raw = RawObjectInstance::scanned(&module, key, &module.path).unwrap();
            let mut mounts = MountTableCache::default();
            let outcome = pin_scanned_object(
                &view,
                raw,
                None,
                Some(0),
                &|_| Err("test pinned identity never runs on a stopped budget".into()),
                &mut mounts,
                &mut budget,
            );
            match outcome {
                Err(PinOutcome::Wait {
                    cause: actual,
                    reason,
                    ..
                }) => {
                    assert_eq!(actual, cause, "{site}: the wait names its exact cause");
                    if wrapped {
                        assert_eq!(
                            reason,
                            crate::discovery::scan::mount_table_read_reason(
                                std::process::id(),
                                stop
                            ),
                            "{site}: the read's own stop arrives wrapped"
                        );
                    } else {
                        assert_eq!(reason, stop, "{site}: a proof-step stop arrives bare");
                    }
                }
                other => panic!(
                    "{site}: a healable mount-table stop waits, never {:?}",
                    other.as_ref().map(|_| ())
                ),
            }
        }
    }

    /// Pre-copy-up control twin: a collection stop is never retried, so
    /// it keeps the fixed unreadable text byte for byte — the healable
    /// gate must not swallow it.
    #[test]
    fn pre_copy_up_mountinfo_collection_stop_keeps_the_fixed_text() {
        let view = ProcessView::open(ProcessViewId::for_test(22), std::process::id()).unwrap();
        let (path, key) = maps_libc_line(std::process::id());
        let mut module = module(key);
        module.path = path;
        module.pre_copy_up = Some(0);
        let raw = RawObjectInstance::scanned(&module, key, &module.path).unwrap();
        let mut mounts = MountTableCache::default();
        let mut budget = CaptureWorkBudget::default();
        budget
            .pass_owner()
            .set_scan_stop(crate::discovery::scan::COLLECTION_STOP_REASON);
        let outcome = pin_scanned_object(
            &view,
            raw,
            None,
            Some(0),
            &|_| Err("test pinned identity never runs on a stopped budget".into()),
            &mut mounts,
            &mut budget,
        );
        match outcome {
            Err(PinOutcome::Unproven { reason, .. }) => {
                assert_eq!(
                    reason, "the target mount table is unreadable; the pre-copy-up pin was refused",
                    "a collection stop keeps the fixed text byte for byte"
                );
            }
            other => panic!(
                "a collection stop is missing evidence, never a wait: {:?}",
                other.as_ref().map(|_| ())
            ),
        }
    }

    /// Pre-copy-up futile twin: a stop against a zero cap can never
    /// heal, so the outer futile rule refuses it — but the refusal names
    /// the actual stop instead of the fixed unreadable text.
    #[test]
    fn pre_copy_up_zero_cap_mountinfo_stop_names_its_stop() {
        let view = ProcessView::open(ProcessViewId::for_test(23), std::process::id()).unwrap();
        let (path, key) = maps_libc_line(std::process::id());
        let mut module = module(key);
        module.path = path;
        module.pre_copy_up = Some(0);
        let raw = RawObjectInstance::scanned(&module, key, &module.path).unwrap();
        let mut mounts = MountTableCache::default();
        let mut budget = CaptureWorkBudget::with_work_ceiling(0);
        let outcome = pin_scanned_object(
            &view,
            raw,
            None,
            Some(0),
            &|_| Err("test pinned identity never runs on a stopped budget".into()),
            &mut mounts,
            &mut budget,
        );
        match outcome {
            Err(PinOutcome::Unproven { reason, .. }) => {
                assert!(
                    reason.contains(crate::discovery::scan::WORK_CEILING_REASON),
                    "a futile stop refuses but names its stop: {reason}"
                );
            }
            other => panic!(
                "a zero cap refuses, never waits: {:?}",
                other.as_ref().map(|_| ())
            ),
        }
    }

    /// Gate table for the pre-copy-up mountinfo site: each healable stop
    /// detail keeps its exact wrapped text (the outer classifier waits on
    /// it); a collection stop and every non-stop error keep the fixed
    /// text byte for byte.
    #[test]
    fn pre_copy_up_mountinfo_gate_keeps_exact_stop_text() {
        let view = ProcessView::open(ProcessViewId::for_test(24), std::process::id()).unwrap();
        let wrapped = |detail: &str| {
            crate::discovery::scan::mount_table_read_reason(std::process::id(), detail)
        };
        for stop in [
            WORK_CEILING_REASON,
            SCAN_DEADLINE_REASON,
            SCAN_CLOCK_REASON,
            IO_CEILING_REASON,
            TABLE_WINDOW_CEILING_REASON,
            INTERFACE_WINDOW_CEILING_REASON,
        ] {
            let error = wrapped(stop);
            assert_eq!(
                PinOutcome::for_pre_copy_up_mountinfo_error(&view, error.clone()),
                PinOutcome::Unproven {
                    cause: UnprovenCause::IdentityUnreadable,
                    reason: error,
                },
                "healable [{stop}] preserves its text for the outer wait"
            );
            assert_eq!(
                PinOutcome::for_pre_copy_up_mountinfo_error(&view, stop.to_string()),
                PinOutcome::Unproven {
                    cause: UnprovenCause::IdentityUnreadable,
                    reason: stop.to_string(),
                },
                "bare healable [{stop}] preserves its text for the outer wait"
            );
        }
        for error in [
            wrapped(COLLECTION_STOP_REASON),
            "cannot open pid 7's mount table: os error 2".to_string(),
            scopekit_procfs::mountinfo::MOUNTINFO_CEILING_REASON.to_string(),
            wrapped(scopekit_procfs::mountinfo::MOUNTINFO_CEILING_REASON),
            wrapped(crate::discovery::scan::MOUNTINFO_RESUME_REASON),
            wrapped(crate::discovery::scan::MOUNTINFO_GENERATION_CHANGED_REASON),
            "synthetic stop nobody latches".to_string(),
            // The refusal sentence embedded mid-text never classifies:
            // matching is prefix-anchored, never substring.
            format!(
                "prefix {}",
                crate::discovery::scan::MOUNTINFO_PARK_REFUSED_REASON
            ),
            wrapped(&format!(
                "prefix {}",
                crate::discovery::scan::MOUNTINFO_PARK_REFUSED_REASON
            )),
        ] {
            assert_eq!(
                PinOutcome::for_pre_copy_up_mountinfo_error(&view, error),
                PinOutcome::for_mountinfo_unreadable(),
                "non-healable input keeps the fixed text"
            );
        }
        // A named pool park refusal waits as the resource refusal it is
        // (ruling N2), bare or mount-table-wrapped, never the fixed
        // unreadable text.
        let refused = |bytes: usize| {
            format!(
                "{} ({} bytes read so far)",
                crate::discovery::scan::MOUNTINFO_PARK_REFUSED_REASON,
                bytes
            )
        };
        for error in [refused(18), wrapped(&refused(1048577))] {
            assert_eq!(
                PinOutcome::for_pre_copy_up_mountinfo_error(&view, error.clone()),
                PinOutcome::Wait {
                    cause: WaitCause::ParkRefused,
                    retry: RetryOwner::ViewRescan,
                    reason: error,
                },
                "a park refusal waits with its exact text"
            );
        }
    }

    /// The merged-path view classifier gives the named pool park refusal
    /// its typed wait on live and dead views alike: a resource refusal
    /// preempts liveness, like handle exhaustion.
    #[test]
    fn view_error_park_refusal_waits_on_live_and_dead_views() {
        let live = ProcessView::open(ProcessViewId::for_test(242), std::process::id()).unwrap();
        assert!(live.still_the_same());
        let dead =
            crate::process::reused_process_view_for_test(ProcessViewId::for_test(243), std::process::id())
                .unwrap();
        assert!(!dead.still_the_same());
        let error = format!(
            "{} ({} bytes read so far)",
            crate::discovery::scan::MOUNTINFO_PARK_REFUSED_REASON,
            7
        );
        for view in [&live, &dead] {
            assert_eq!(
                PinOutcome::for_view_error(view, error.clone()),
                PinOutcome::Wait {
                    cause: WaitCause::ParkRefused,
                    retry: RetryOwner::ViewRescan,
                    reason: error.clone(),
                },
                "a park refusal waits whatever the view's liveness"
            );
        }
        assert_eq!(
            PinOutcome::for_view_error(&live, "mount table unreadable".into()),
            PinOutcome::Unproven {
                cause: UnprovenCause::IdentityUnreadable,
                reason: "mount table unreadable".into(),
            },
            "other view errors keep their missing-evidence shape"
        );
    }

    /// The map_files fallback routes a park refusal inside its unproven
    /// detail to the typed wait (keeping the composed gap text) instead
    /// of filing fallback-unproven; other details are unchanged. Both
    /// the bare sentence and the production mount-table wrapper classify.
    #[test]
    fn map_files_refusal_park_refusal_waits() {
        let bare = format!(
            "{} ({} bytes read so far)",
            crate::discovery::scan::MOUNTINFO_PARK_REFUSED_REASON,
            3
        );
        let wrapped = crate::discovery::scan::mount_table_read_reason(7, &bare);
        for detail in [bare, wrapped] {
            assert_eq!(
                PinOutcome::for_map_files_refusal(
                    "gap".into(),
                    MapFilesRefusal::Unproven(detail.clone())
                ),
                PinOutcome::Wait {
                    cause: WaitCause::ParkRefused,
                    retry: RetryOwner::ViewRescan,
                    reason: format!("gap (map_files fallback: {detail})"),
                },
                "a park refusal waits with the composed gap text"
            );
        }
        assert_eq!(
            PinOutcome::for_map_files_refusal(
                "gap".into(),
                MapFilesRefusal::Unproven("VMA identity unreadable: probe".into())
            ),
            PinOutcome::unproven(
                UnprovenCause::FallbackUnproven,
                "gap (map_files fallback: VMA identity unreadable: probe)".into()
            ),
            "other unproven details keep their shape"
        );
    }

    /// Twin: a Gone pin loss files its gap without rejecting the key,
    /// so other views' live pins on the same file survive churn.
    #[test]
    fn gone_pin_loss_keeps_live_pins_on_its_key() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let mut source = image_pins(&[(key, "aaaaaaaa", 1)]);
        let entry = source.by_id.pop_first().unwrap().1;
        let raw = entry.raw.clone();
        let mut pinned = PinnedObjects::empty();
        let mut skipped = Vec::new();
        record_scanned_candidate(
            &mut pinned,
            ProcessViewId::for_test(0),
            raw.clone(),
            Ok(entry),
            &mut skipped,
            true,
        );
        assert_eq!(pinned.pinned().count(), 1);
        record_scanned_candidate(
            &mut pinned,
            ProcessViewId::for_test(1),
            raw,
            Err(PinOutcome::Gone {
                evidence: ExitEvidence::ProcessGenerationExited,
                reason: "mapping identity unavailable".into(),
            }),
            &mut skipped,
            true,
        );
        assert_eq!(
            pinned.pinned().count(),
            1,
            "a gone view must not nuke live pins on its key"
        );
        assert!(
            skipped.iter().any(|skip| !skip.reason.is_empty()),
            "the gone observation still files its gap: {skipped:?}"
        );
    }

    /// Every typed retryable wait files under the fixed wait subject the
    /// defer-whole classifiers recognise. Deadline and I/O-ceiling stops
    /// are transient exactly like handle exhaustion: filing them under the
    /// object path would turn a fresh-pass retry into a terminal refusal.
    #[test]
    fn wait_causes_share_the_wait_subject() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let raw = image_pins(&[(key, "aaaaaaaa", 1)])
            .by_id
            .pop_first()
            .unwrap()
            .1
            .raw;
        for cause in [
            WaitCause::HandleExhaustion,
            WaitCause::ReserveStop,
            WaitCause::BudgetStop,
            WaitCause::ParkRefused,
            WaitCause::IoCeiling,
            WaitCause::WorkCeiling,
            WaitCause::Deadline,
            WaitCause::ClockUnavailable,
            WaitCause::TableWindowCeiling,
            WaitCause::InterfaceWindowCeiling,
        ] {
            let mut pinned = PinnedObjects::empty();
            let mut skipped = Vec::new();
            record_scanned_candidate(
                &mut pinned,
                ProcessViewId::for_test(0),
                raw.clone(),
                Err(PinOutcome::Wait {
                    cause,
                    retry: RetryOwner::ViewRescan,
                    reason: "wait for the next pass".to_string(),
                }),
                &mut skipped,
                true,
            );
            assert_eq!(skipped.len(), 1, "{cause:?} files exactly one skip");
            assert_eq!(
                skipped[0].subject, PIN_WAIT_SUBJECT,
                "{cause:?} must file the defer-whole wait subject"
            );
            assert!(!pinned.rejects(key), "{cause:?} never rejects the key");
        }
    }

    #[test]
    /// Controller ruling 11:38 (1): unavailable observations never
    /// reject, so a repeated unavailable member emits no ambiguity
    /// category — only proven collisions do. Both views keep their
    /// named skips and the key stays admitted.
    fn two_unavailable_same_key_observations_file_named_skips_without_ambiguity() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let raw = image_pins(&[(key, "aaaaaaaa", 1)])
            .by_id
            .pop_first()
            .unwrap()
            .1
            .raw;
        let mut aggregate = PinnedObjects::empty();
        let mut skipped = Vec::new();
        for view in 1..=2 {
            let mut pins = PinnedObjects::empty();
            let mut raw = raw.clone();
            raw.mount_namespace = Some(MountNamespaceId {
                device: 1,
                inode: view,
            });
            record_scanned_candidate(
                &mut pins,
                ProcessViewId::for_test(view as u32),
                raw,
                Err(PinOutcome::Unproven {
                    cause: UnprovenCause::IdentityUnreadable,
                    reason: format!("/private/view-{view}.so: ROUND1_UNAVAILABLE_ERROR_{view}"),
                }),
                &mut skipped,
                true,
            );
            skipped.extend(aggregate.absorb(pins));
        }

        assert_eq!(aggregate.pinned().count(), 0);
        assert!(
            !aggregate.rejects(key),
            "the key stays admitted without a proven collision"
        );
        for view in 1..=2 {
            assert!(
                skipped.iter().any(|skip| skip
                    .reason
                    .contains(&format!("ROUND1_UNAVAILABLE_ERROR_{view}"))),
                "view {view} keeps its named skip: {skipped:?}"
            );
        }
        assert!(
            skipped
                .iter()
                .all(|skip| !skip.reason.contains("physical identity is ambiguous")),
            "no ambiguity without a proven collision: {skipped:?}"
        );
    }

    /// Twin (B1 discriminator, controller ruling 17:27): an
    /// UNAVAILABLE observation and a REFUSED observation on one key
    /// stay distinct. The unavailable one files its named skip
    /// without refusing, so the lone refusal pairs with nothing —
    /// no ambiguity, no rejection — and a proven peer filed after
    /// still binds.
    #[test]
    fn unavailable_and_refused_observations_on_one_key_stay_distinct() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let mut source = image_pins(&[(key, "aaaaaaaa", 1)]);
        let entry = source.by_id.pop_first().unwrap().1;
        let raw = entry.raw.clone();
        let mut pins = PinnedObjects::empty();
        let mut skipped = Vec::new();
        record_scanned_candidate(
            &mut pins,
            ProcessViewId::for_test(1),
            raw.clone(),
            Err(PinOutcome::Unproven {
                cause: UnprovenCause::IdentityUnreadable,
                reason: "mapping identity unavailable: mount table unreadable".to_string(),
            }),
            &mut skipped,
            true,
        );
        record_scanned_candidate(
            &mut pins,
            ProcessViewId::for_test(2),
            raw.clone(),
            Err(PinOutcome::Unproven {
                cause: UnprovenCause::OpenFailed,
                reason: "TEST refused".to_string(),
            }),
            &mut skipped,
            true,
        );
        assert_eq!(
            pins.refused_keys,
            BTreeSet::from([(ProcessViewId::for_test(2), key)]),
            "only the refused observation refuses: {:?}",
            pins.refused_keys
        );
        assert!(
            pins.ambiguous_keys.is_empty(),
            "a lone refusal pairs with nothing: {:?}",
            pins.ambiguous_keys
        );
        assert!(
            !pins.rejects(key),
            "the key stays admitted without a proven collision"
        );
        assert!(
            skipped
                .iter()
                .any(|skip| skip.reason.contains("mount table unreadable")),
            "the unavailable observation keeps its named skip: {skipped:?}"
        );
        assert!(
            skipped
                .iter()
                .any(|skip| skip.reason.contains("TEST refused")),
            "the refused observation keeps its named skip: {skipped:?}"
        );
        record_scanned_candidate(
            &mut pins,
            ProcessViewId::for_test(3),
            raw,
            Ok(entry),
            &mut skipped,
            true,
        );
        assert_eq!(
            pins.pinned().count(),
            1,
            "a proven peer filed after still binds"
        );
        assert!(
            !pins.rejects(key),
            "the proven peer stays admitted: {skipped:?}"
        );
    }

    /// Re-exec channel for the self-chrooting pin fixture below. The parent
    /// half respawns this same test binary with these variables set; the child
    /// half enters a fresh mount namespace (via the `unshare(1)` launch),
    /// chroots to an empty directory and sleeps until the parent kills it. Its
    /// mappings keep their pre-chroot host paths, exactly like a sandboxed
    /// browser child jailed in a dead helper's `/proc/<pid>/fdinfo`: the
    /// retained target root cannot serve the mapped objects, and the foreign
    /// mount namespace correctly refuses the host-root fallback.
    const PIN_JAIL_MODE_ENV: &str = "P11SCOPE_PIN_JAIL_MODE";
    const PIN_JAIL_DIR_ENV: &str = "P11SCOPE_PIN_JAIL_DIR";
    const PIN_JAIL_PARENT_NS_ENV: &str = "P11SCOPE_PIN_JAIL_PARENT_NS";

    fn pin_jail_child_main() {
        let parent = std::env::var(PIN_JAIL_PARENT_NS_ENV).unwrap();
        let own = std::fs::read_link("/proc/self/ns/mnt")
            .unwrap()
            .display()
            .to_string();
        assert_ne!(
            own, parent,
            "the pin jail child must run in a fresh mount namespace"
        );
        let dir = std::env::var(PIN_JAIL_DIR_ENV).unwrap();
        let dir_c = std::ffi::CString::new(dir).unwrap();
        // SAFETY: a NUL-terminated path; chroot affects only this child.
        assert_eq!(
            unsafe { libc::chroot(dir_c.as_ptr()) },
            0,
            "pin jail child cannot chroot"
        );
        let slash = std::ffi::CString::new("/").unwrap();
        // SAFETY: a NUL-terminated path; chdir affects only this child.
        assert_eq!(
            unsafe { libc::chdir(slash.as_ptr()) },
            0,
            "pin jail child cannot chdir after chroot"
        );
        // Bounded sleep: the parent kills this child once pinned; the bound
        // only reaps orphans if the parent dies first.
        std::thread::sleep(std::time::Duration::from_secs(120));
    }

    /// A live child held inside an empty root directory. Killed and reaped on
    /// drop, on every exit path.
    struct PinJailChild {
        child: std::process::Child,
        dir: tempfile::TempDir,
    }

    /// Named-precondition gate for the pin-jail cell: root (chroot),
    /// `unshare(1)` and a mintable mount namespace. Any miss FAILS with
    /// its name; nothing here ever skips.
    fn pin_jail_preflight() -> Result<(), String> {
        // SAFETY: geteuid takes no arguments and has no side effects.
        if unsafe { libc::geteuid() } != 0 {
            return Err("PIN-JAIL-PREFLIGHT root: chroot and mount namespaces need root".into());
        }
        match std::process::Command::new("unshare")
            .args(["-m", "true"])
            .output()
        {
            Ok(output) if output.status.success() => Ok(()),
            Ok(output) => {
                let stderr = String::from_utf8_lossy(&output.stderr);
                if stderr.contains("Operation not permitted") {
                    Err(format!(
                        "PIN-JAIL-PREFLIGHT mountns: the kernel refused the fixture mount namespace: {}",
                        stderr.trim()
                    ))
                } else {
                    // Anything else proceeds so a real failure surfaces
                    // loudly at the launch below.
                    Ok(())
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Err(format!(
                "PIN-JAIL-PREFLIGHT mountns: unshare(1) is unavailable: {error}"
            )),
            Err(error) => Err(format!(
                "PIN-JAIL-PREFLIGHT mountns: cannot probe mount namespaces: {error}"
            )),
        }
    }

    impl PinJailChild {
        /// Spawn the child half of `test` via `unshare -m` so the whole
        /// child process starts in a fresh mount namespace, then chroots
        /// to `jail`: an empty directory for `"dir"` mode, or a live
        /// helper's `/proc/<pid>/fdinfo` for `"dangle"` mode (the caller
        /// kills the helper once the child is rooted, leaving the exact
        /// dead-helper jail a sandboxed browser child runs in). `owned`
        /// is caller scratch the child outlives (the `"dir"` target
        /// itself). The caller passes [`pin_jail_preflight`] first; a
        /// missing precondition fails there with its name, never here.
        fn spawn(
            mode: &str,
            test: &str,
            jail: std::path::PathBuf,
            owned: tempfile::TempDir,
        ) -> Self {
            // SAFETY: geteuid takes no arguments and has no side effects.
            assert_eq!(
                unsafe { libc::geteuid() },
                0,
                "this cell needs root (chroot)"
            );
            let parent_ns = std::fs::read_link("/proc/self/ns/mnt")
                .unwrap()
                .display()
                .to_string();
            let exe = std::env::current_exe().unwrap();
            let mut command = std::process::Command::new("unshare");
            command.arg("-m").arg(&exe).args([
                "--exact",
                test,
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ]);
            command
                .env(PIN_JAIL_MODE_ENV, mode)
                .env(PIN_JAIL_DIR_ENV, &jail)
                .env(PIN_JAIL_PARENT_NS_ENV, &parent_ns);
            let mut child = command.spawn().expect("spawn pin jail child");
            let pid = child.id();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
            loop {
                if std::fs::read_link(format!("/proc/{pid}/root")).is_ok_and(|link| link == jail) {
                    break;
                }
                if let Some(status) = child.try_wait().unwrap() {
                    panic!("pin jail child exited early: {status:?}");
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "pin jail child never entered {}",
                    jail.display()
                );
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Self { child, dir: owned }
        }

        fn pid(&self) -> u32 {
            self.child.id()
        }
    }

    impl Drop for PinJailChild {
        fn drop(&mut self) {
            // SAFETY: signal a known child pid; failure means it already exited.
            unsafe {
                libc::kill(self.child.id() as libc::pid_t, libc::SIGKILL);
            }
            let _ = self.child.wait();
        }
    }

    /// One mapped libc line from a `/proc/<pid>/maps` snapshot: the
    /// host-absolute path plus the maps-rendered key. The libc filename is
    /// probed, never hard-coded to a distribution path.
    fn maps_libc_line(pid: u32) -> (String, ObjectKey) {
        let maps = std::fs::read_to_string(format!("/proc/{pid}/maps"))
            .unwrap_or_else(|_| panic!("fixture process {pid} must have readable maps"));
        for line in maps.lines() {
            let mut fields = line.split_whitespace();
            let (Some(_range), Some(_perms), Some(_offset), Some(dev), Some(ino)) = (
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
            ) else {
                continue;
            };
            let path = fields.last().unwrap_or("");
            if !path.starts_with('/') || !path.contains("libc.so") {
                continue;
            }
            let (major, minor) = dev.split_once(':').unwrap();
            let key = ObjectKey {
                device: Device {
                    major: u64::from_str_radix(major, 16).unwrap(),
                    minor: u64::from_str_radix(minor, 16).unwrap(),
                },
                inode: ino.parse().unwrap(),
            };
            return (path.to_string(), key);
        }
        panic!("fixture process {pid} must map its libc");
    }

    fn pin_jail_module(
        view: &ProcessView,
        key: ObjectKey,
        path: &str,
    ) -> crate::discovery::scan::ScannedModule {
        crate::discovery::scan::ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view: view.id(),
            mount_namespace: view.mount_namespace(),
            key,
            path: path.to_string(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: None,
            exports: Vec::new(),
            tables: Vec::new(),
            interfaces: Vec::new(),
        }
    }
