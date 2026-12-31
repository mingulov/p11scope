
#[test]
fn d3b_failed_strict_census_never_reenumerates_or_restores_batch() {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::MetadataExt;
    for refusal in ["timeout", "entry cap", "stopped budget"] {
        let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(16, 0, 0), 2);
        let mut custody = ExaminedCustody::new(owner.clone(), BTreeMap::new());
        let file = tempfile::tempfile().unwrap();
        let fd = file.as_raw_fd();
        let meta = file.metadata().unwrap();
        let key = ObjectKey {
            device: scopekit_procfs::maps::Device {
                major: libc::major(meta.dev()) as u64,
                minor: libc::minor(meta.dev()) as u64,
            },
            inode: meta.ino(),
        };
        let scan = custody.begin_scan();
        assert!(custody.offer_for_test(
            scan,
            ExaminedObject {
                key,
                identity: scopekit_identity::file::keys::StatFileId::from_word(meta.dev(), meta.ino(), None),
                key_is_identity: false,
            },
            file
        ));
        let (policy, calls) =
            crate::discovery::sweep_attribution::count_censuses_for_test(|| {
                identity_confirmation_policy(&mut custody, Err(format!("injected {refusal}")))
                    .unwrap()
            });
        assert_eq!(calls, 0, "strict refusal retried a census after {refusal}");
        assert_eq!(
            (policy.headroom, policy.workers, policy.retained),
            (3, 0, 0)
        );
        assert!(custody.failed());
        assert_eq!(owner.snapshot().examined, 0);
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: fstat observes a possibly closed descriptor; matching
        // metadata only guards against FD-number reuse by other tests.
        let still_held = unsafe { libc::fstat(fd, stat.as_mut_ptr()) } == 0 && {
            // SAFETY: successful fstat initialized stat.
            let stat = unsafe { stat.assume_init() };
            stat.st_dev == meta.dev() && stat.st_ino == meta.ino()
        };
        assert!(!still_held, "strict refusal leaked its examined File");
        assert_eq!(owner.examined_capacity(), 0);
        assert!(owner.examined().is_err());
    }
}

use super::*;
use crate::discovery::scan::{ScannedEntry, ScannedInterface, ScannedTable};

mod application {
    use super::*;
    use crate::discovery::identity::pin_scanned_view_objects;
    use crate::fixture_guard::DieWithParent as _;
    use crate::inspect_identity::{
        InspectApplicationResult, InspectIdentityUnknown, InspectImageReader,
        ProcessViewImageReader, application_from_confirmed_member, application_json,
    };
    use std::io::{BufRead, Write};
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    struct OwnedExec(Child);
    impl OwnedExec {
        fn new() -> Self {
            let mut child = Command::new("/bin/sh")
                .args(["-c", "printf 'ready\\n'; read trigger; exec /bin/sleep 30"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .die_with_parent()
                .spawn()
                .unwrap();
            let mut ready = String::new();
            std::io::BufReader::new(child.stdout.take().unwrap())
                .read_line(&mut ready)
                .unwrap();
            assert_eq!(ready, "ready\n");
            Self(child)
        }
        fn exec(&mut self, before: &ExeIdentity) {
            self.0.stdin.as_mut().unwrap().write_all(b"go\n").unwrap();
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                if read_exe_identity(self.0.id()).is_some_and(|exe| exe != *before) {
                    break;
                }
                assert!(Instant::now() < deadline, "owned child did not exec");
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
    impl Drop for OwnedExec {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    struct OsReader<'a> {
        os: ProcessViewImageReader<'a>,
        unreadable: bool,
    }
    impl InspectImageReader for OsReader<'_> {
        fn exe_identity(&mut self) -> Option<ExeIdentity> {
            if self.unreadable {
                None
            } else {
                self.os.exe_identity()
            }
        }
        fn start_time(&mut self) -> Option<u64> {
            self.os.start_time()
        }
        fn still_same(&mut self) -> bool {
            self.os.still_same()
        }
        fn validate_generation(&mut self) -> Result<(), InspectIdentityUnknown> {
            self.os.validate_generation()
        }
    }

    fn member(pid: u32) -> MemberResult {
        MemberResult {
            read_ns: None,
            libraries: None,
            mapping_scan_completed: true,
            hints_examined: true,
            pid,
            view: ProcessViewId::for_test(0),
            status: MemberStatus::Scanned,
            work_disposition: MemberWorkDisposition::NoBudgetStop,
            own_work: 0,
            generation: None,
            complete_scan: None,
            application: InspectApplicationResult::Unknown(InspectIdentityUnknown::NotExamined),
            modules: Vec::new(),
            examined: Vec::new(),
            pins: PinnedObjects::empty(),
            gaps: Vec::new(),
            scan_ms: 0,
        }
    }

    fn catalog_for(member: MemberResult) -> Catalog {
        let mut catalog = super::catalog_with(vec![super::object(
            "/opt/vendor/libprovider.so",
            42,
            None,
            member.pid,
            AdmissionRecord::Unresolved {
                reasons: vec!["fixture".into()],
            },
        )]);
        let pid = member.pid;
        catalog.objects[0].mappings = vec![(pid, Some(member.view))];
        catalog.objects[0].observations[0].pid = pid;
        catalog.processes = vec![ProcessRecord {
            pid,
            status: member.status,
            work_disposition: member.work_disposition,
            own_work: member.own_work,
            objects: vec![0],
            generation: member.generation,
            complete_scan: member.complete_scan,
            application: member.application,
            hints_examined: member.hints_examined,
        }];
        catalog.skipped = member.gaps;
        catalog
    }

    fn os_diagnosis(
        exec_before_scan: bool,
        exec_during_pin: bool,
        unreadable: bool,
    ) -> (serde_json::Value, String, String) {
        let mut child = OwnedExec::new();
        let pid = child.0.id();
        let pin = crate::process::PidPin::open(pid).unwrap();
        assert!(pin.pidfd().is_ok(), "live pidfd control is required");
        let view = ProcessView::open(ProcessViewId::for_test(0), pid).unwrap();
        let before = read_exe_identity(pid).unwrap();
        let birth = crate::process::process_start_time(pid).unwrap();
        let mut reader = OsReader {
            os: ProcessViewImageReader::new(&view),
            unreadable: false,
        };
        let member = scan_member_application_with(&mut reader, |reader| {
            if exec_before_scan {
                child.exec(&before);
            }
            assert!(view.still_the_same());
            // The production closure scans mappings, then pins providers.
            let scanned = member(pid);
            if exec_during_pin {
                child.exec(&before);
            }
            reader.unreadable = unreadable;
            assert!(view.still_the_same());
            scanned
        });
        assert_eq!(crate::process::process_start_time(pid).unwrap(), birth);
        assert!(view.still_the_same(), "exec kept the original pin live");
        let catalog = catalog_for(member);
        (
            render_json(&catalog),
            render_text_with_verbosity(&catalog, crate::cli::TextVerbosity::Verbose),
            before.path.unwrap(),
        )
    }

    fn assert_unknown(json: &serde_json::Value, text: &str, initial_path: &str, reason: &str) {
        let process = &json["processes"][0];
        assert!(process["application"].is_null());
        assert_eq!(process["application_status"], reason);
        assert!(text.contains(&format!("Unknown executable (PID {})", process["pid"])));
        assert!(!text.contains(initial_path));
        assert_eq!(json["objects"][0]["path"], "/opt/vendor/libprovider.so");
        assert!(text.contains("libprovider.so"));
    }

    #[test]
    fn system_inspect_exec_before_scan_with_live_pin_is_unknown() {
        let (json, text, initial) = os_diagnosis(true, false, false);
        assert_unknown(&json, &text, &initial, "changed");
    }
    #[test]
    fn system_inspect_exec_during_pin_is_unknown() {
        let (json, text, initial) = os_diagnosis(false, true, false);
        assert_unknown(&json, &text, &initial, "changed");
    }
    #[test]
    fn system_inspect_final_exe_unreadable_is_unknown() {
        let (json, text, initial) = os_diagnosis(false, false, true);
        assert_unknown(&json, &text, &initial, "unavailable");
    }
    #[test]
    fn system_inspect_unchanged_executable_is_named_in_text_and_json() {
        let (json, text, initial) = os_diagnosis(false, false, false);
        assert_eq!(json["processes"][0]["application_status"], "observed");
        assert_eq!(json["processes"][0]["application"]["path"], initial);
        assert!(text.contains(&initial));
        let basename = std::path::Path::new(&initial)
            .file_name()
            .unwrap()
            .to_str()
            .unwrap();
        assert!(text.contains(&format!("{basename} (PID ")));
        assert!(text.contains("activity was not captured by inspect"));
        assert!(json["objects"][0].get("calls").is_none());
    }
    #[test]
    fn system_inspect_os_scan_adapter_retains_the_owned_executable() {
        let pid = std::process::id();
        let mut table = crate::discovery::handle_table::HandleTable::new(1000);
        let mut budget = CaptureWorkBudget::default();
        let baseline = budget.consumption_snapshot();
        let result = scan_member(
            pid,
            ProcessViewId::for_test(0),
            &[],
            &HookRegistry::builtin(),
            &mut budget,
            &mut DiscoveryNoiseAggregator::default(),
            &mut table,
            false,
            baseline,
        );
        assert!(result.status.inventoried());
        let json = application_json(&result.application);
        assert_eq!(json["application_status"], "observed");
        assert_eq!(
            json["application"]["path"],
            read_exe_identity(pid).unwrap().path.unwrap()
        );
    }

    /// Task-5 inspect twin: a member mapping three distinct providers
    /// pins two into a cap-2 table; the third files one named member
    /// gap while the member still inventories.
    #[test]
    fn handle_table_inspect_member_pins_two_of_three_with_named_gap() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("provider.c");
        std::fs::write(
            &source,
            r#"
#include <stddef.h>
__attribute__((visibility("default"), noinline))
int C_GetFunctionList(void **out) {
if (out != NULL) *out = NULL;
return 0;
}
"#,
        )
        .unwrap();
        let mut libraries = Vec::new();
        for name in ["provider-a.so", "provider-b.so", "provider-c.so"] {
            let library = dir.path().join(name);
            // Separate links, so each copy carries its own build id:
            // three distinct providers, never three aliases of one.
            assert!(
                std::process::Command::new("gcc")
                    .args(["-shared", "-fPIC", "-o"])
                    .arg(&library)
                    .arg(&source)
                    .status()
                    .unwrap()
                    .success()
            );
            libraries.push(library);
        }
        let runner_source = dir.path().join("runner.c");
        std::fs::write(
            &runner_source,
            r#"
#include <dlfcn.h>
#include <unistd.h>
int main(int argc, char **argv) {
if (argc < 2) return 2;
for (int i = 1; i < argc; i++) {
    if (dlopen(argv[i], RTLD_NOW | RTLD_LOCAL) == NULL) return 3;
}
for (;;) pause();
return 0;
}
"#,
        )
        .unwrap();
        let runner = dir.path().join("runner");
        assert!(
            std::process::Command::new("gcc")
                .arg("-o")
                .arg(&runner)
                .arg(&runner_source)
                .arg("-ldl")
                .status()
                .unwrap()
                .success()
        );
        let mut spawn = std::process::Command::new(&runner);
        for library in &libraries {
            spawn.arg(library);
        }
        struct Guard(std::process::Child);
        impl Drop for Guard {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let child = Guard(spawn.die_with_parent().spawn().unwrap());
        let pid = child.0.id();
        let names: Vec<String> = libraries
            .iter()
            .map(|library| library.to_string_lossy().into_owned())
            .collect();
        for _ in 0..200 {
            let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap_or_default();
            if names.iter().all(|name| {
                maps.lines().any(|line| {
                    line.split_whitespace()
                        .last()
                        .is_some_and(|path| path == name)
                })
            }) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let mut table = crate::discovery::handle_table::HandleTable::new(2);
        let mut budget = CaptureWorkBudget::default();
        let baseline = budget.consumption_snapshot();
        let result = scan_member(
            pid,
            ProcessViewId::for_test(0),
            &[],
            &HookRegistry::builtin(),
            &mut budget,
            &mut DiscoveryNoiseAggregator::default(),
            &mut table,
            false,
            baseline,
        );
        assert!(result.status.inventoried());
        assert_eq!(
            result.modules.len(),
            3,
            "all three providers scan or the twin is vacuous"
        );
        assert_eq!(
            result.pins.pinned().count(),
            2,
            "the cap-2 table holds two providers"
        );
        let budget_gaps: Vec<_> = result
            .gaps
            .iter()
            .filter(|gap| gap.reason.contains("library-handle budget exhausted"))
            .collect();
        assert_eq!(
            budget_gaps.len(),
            1,
            "the third provider files exactly one budget gap"
        );
        let gap = budget_gaps[0];
        assert_eq!(gap.pid, Some(pid), "the gap is a member gap");
        assert!(
            names.iter().any(|name| gap.reason.contains(name.as_str())),
            "the gap names the refused provider"
        );
    }
    #[test]
    fn system_inspect_memory_unavailable_can_retain_a_valid_receipt() {
        let view = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
        let result =
            scan_member_application_with(&mut ProcessViewImageReader::new(&view), |_| {
                let mut row = member(view.pid());
                row.mapping_scan_completed = ScanOutcome::Unavailable {
                    reason: "ptrace",
                    modules: Vec::new(),
                    skipped: Vec::new(),
                }
                .mapping_scan_completed();
                row.status = MemberStatus::MemoryUnavailable { reason: "ptrace" };
                row
            });
        assert_eq!(
            application_json(&result.application)["application_status"],
            "observed"
        );
    }

    #[test]
    fn system_inspect_final_mapping_failure_with_stable_exe_withholds_identity() {
        let view = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
        for read_failure in [false, true] {
            let result = scan_member_application_with(
                &mut ProcessViewImageReader::new(&view),
                |reader| {
                    let mut budget = CaptureWorkBudget::default();
                    let outcome = crate::discovery::scan::final_maps_refusal_for_test(
                        reader.view(),
                        &mut budget,
                        read_failure,
                    );
                    assert!(outcome.modules().is_empty());
                    let (pins, skips) =
                        pin_scanned_view_objects(reader.view(), outcome.modules(), &mut budget)
                            .unwrap();
                    assert!(skips.is_empty());
                    assert!(!retirement_scan_allows_absence(
                        &[],
                        &outcome,
                        &skips,
                        (None, (0, 0)),
                        (budget.stopped_reason(), budget.refusal_counts())
                    ));
                    let mut row = member(view.pid());
                    row.mapping_scan_completed = outcome.mapping_scan_completed();
                    row.modules = outcome.modules().to_vec();
                    row.gaps = outcome
                        .skipped()
                        .iter()
                        .cloned()
                        .map(|skip| PidGap::member(view.pid(), skip))
                        .collect();
                    row.status = match outcome {
                        ScanOutcome::Scanned { .. } => MemberStatus::Scanned,
                        ScanOutcome::Unavailable { reason, .. } => {
                            MemberStatus::MemoryUnavailable { reason }
                        }
                    };
                    row.pins = pins;
                    row
                },
            );
            assert!(view.still_the_same());
            assert!(result.complete_scan.is_none());
            let mut catalog = catalog_for(result);
            catalog.objects.clear();
            catalog.processes[0].objects.clear();
            let json = render_json(&catalog);
            let text = render_text_with_verbosity(&catalog, crate::cli::TextVerbosity::Verbose);
            assert_eq!(json["processes"][0]["application_status"], "not_examined");
            assert!(json["processes"][0]["application"].is_null());
            assert!(text.contains(&format!("Unknown executable (PID {})", view.pid())));
            assert!(text.contains("final mapping validation unavailable"));
            assert!(
                catalog
                    .skipped
                    .iter()
                    .any(|gap| gap.reason.contains("final mapping validation unavailable"))
            );
        }
    }
    #[test]
    fn retirement_scan_allows_absence_for_new_no_table_reason() {
        let allows = |reason: String| {
            let outcome = ScanOutcome::Scanned {
                modules: Vec::new(),
                skipped: vec![Skipped {
                    subject: "/opt/p11.so".into(),
                    reason,
                }],
                scan_ms: 0,
            };
            retirement_scan_allows_absence(&[], &outcome, &[], (None, (0, 0)), (None, (0, 0)))
        };
        assert!(
            allows(crate::discovery::scan::no_table_found_reason(
                "/opt/p11.so",
                false
            )),
            "the scan-side reason and the matcher must agree"
        );
        assert!(
            !allows(
                "no function table was found in its file-backed data; a table built at run \
                 time in .bss or on the heap is outside the memory scan's reach"
                    .into()
            ),
            "the bare pre-suffix reason must stay a real gap"
        );
    }
    #[test]
    fn system_inspect_failed_or_unexamined_rows_never_gain_names() {
        let view = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
        for status in [
            MemberStatus::Exited,
            MemberStatus::Unreadable {
                reason: "denied".into(),
            },
            MemberStatus::NotSelected { loss: None },
        ] {
            let result =
                scan_member_application_with(&mut ProcessViewImageReader::new(&view), |_| {
                    let mut row = member(view.pid());
                    row.status = status;
                    row
                });
            assert_eq!(
                application_json(&result.application)["application_status"],
                "not_examined"
            );
        }
        let result =
            scan_member_application_with(&mut ProcessViewImageReader::new(&view), |_| {
                let mut row = member(view.pid());
                let skipped = Skipped {
                    subject: "capture discovery".into(),
                    reason:
                        "memory scan refused: initial mapping validation unavailable: denied"
                            .into(),
                };
                row.mapping_scan_completed = ScanOutcome::Scanned {
                    modules: Vec::new(),
                    skipped: vec![skipped.clone()],
                    scan_ms: 0,
                }
                .mapping_scan_completed();
                row.gaps.push(PidGap::member(view.pid(), skipped));
                row
            });
        assert_eq!(
            application_json(&result.application)["application_status"],
            "not_examined"
        );
    }
    #[test]
    fn system_inspect_confirmed_maps_match_requires_a_retained_path() {
        let member = SweptMember {
            pid: 7,
            start_time: 11,
            exe: ExeIdentity {
                dev: 1,
                ino: 2,
                mtime_secs: 3,
                mtime_nanos: 4,
                path: None,
            },
            objects: Vec::new(),
            unexamined: 0,
        };
        assert_eq!(
            application_json(&application_from_confirmed_member(&member))["application_status"],
            "unavailable"
        );
    }

    #[test]
    fn system_inspect_colliding_basenames_and_provider_paths_stay_separate() {
        let confirmed = |path: &str, ino: u64| {
            application_from_confirmed_member(&SweptMember {
                pid: 7,
                start_time: 11,
                exe: ExeIdentity {
                    dev: 1,
                    ino,
                    mtime_secs: 3,
                    mtime_nanos: 4,
                    path: Some(path.into()),
                },
                objects: Vec::new(),
                unexamined: 0,
            })
        };
        let mut catalog = super::catalog_with(vec![
            super::object(
                "/opt/libprovider.so",
                42,
                None,
                100,
                AdmissionRecord::Unresolved {
                    reasons: Vec::new(),
                },
            ),
            super::object(
                "/opt/libprovider.so",
                43,
                None,
                200,
                AdmissionRecord::Unresolved {
                    reasons: Vec::new(),
                },
            ),
        ]);
        catalog.processes[0].application = confirmed("/opt/a/app", 2);
        catalog.processes[1].application = confirmed("/opt/b/app", 3);
        let json = render_json(&catalog);
        let text = render_text_with_verbosity(&catalog, crate::cli::TextVerbosity::Verbose);
        assert_eq!(json["processes"][0]["application"]["path"], "/opt/a/app");
        assert_eq!(json["processes"][1]["application"]["path"], "/opt/b/app");
        assert_eq!(json["objects"].as_array().unwrap().len(), 2);
        assert_ne!(json["objects"][0]["inode"], json["objects"][1]["inode"]);
        assert!(text.contains("app (PID 100)"));
        assert!(text.contains("app (PID 200)"));
        assert!(text.contains("/opt/a/app"));
        assert!(text.contains("/opt/b/app"));
    }
}
use scopekit_procfs::maps::{Device, ObjectKey};

fn key(inode: u64) -> ObjectKey {
    ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode,
    }
}

fn table(version: (u8, u8), entries: usize) -> ScannedTable {
    ScannedTable {
        version,
        walk: "full",
        entries: (0..entries)
            .map(|index| ScannedEntry {
                name: "C_Sign",
                object: key(11),
                object_path: "/opt/provider.so".into(),
                file_offset: index as u64 * 8,
            })
            .collect(),
        null_entries: vec![],
        unpinned: vec![],
        address: 0x7f00_0000_1000,
        file_offset: Some(0x1000),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    }
}

fn object(
    path: &str,
    inode: u64,
    sha256: Option<&str>,
    pid: u32,
    admission: AdmissionRecord,
) -> CatalogObject {
    CatalogObject {
        kernel: None,
        path: path.into(),
        key: key(inode),
        identity: Some(crate::discovery::identity::KernelFileIdentity::scripted(
            8, 1, inode,
        )),
        sha256: sha256.map(str::to_string),
        build_id: None,
        identity_source: sha256.map(|_| "mountinfo"),
        note: None,
        pre_copy_up: false,
        mappings: vec![(pid, Some(ProcessViewId::for_test(0)))],
        observations: vec![Observation {
            pid,
            path: path.into(),
            exports: vec!["C_GetFunctionList".into()],
            tables: vec![table((2, 40), 2)],
            walks: Vec::new(),
            double_loaded: false,
            evidence: ObservationEvidence::DeepScan,
            interfaces: vec![ScannedInterface {
                index: 0,
                name_class: "exact_standard",
                name_lossy: Some("PKCS 11".into()),
                name_private: Some(b"PKCS 11".to_vec()),
                flags: 0,
                table: Some(0),
            }],
        }],
        admission,
    }
}

fn catalog_with(objects: Vec<CatalogObject>) -> Catalog {
    let admitted = objects
        .iter()
        .filter(|object| matches!(object.admission, AdmissionRecord::Admitted { .. }))
        .count();
    let partial = objects
        .iter()
        .filter(|object| matches!(object.admission, AdmissionRecord::Partial { .. }))
        .count();
    let refused = objects
        .iter()
        .filter(|object| matches!(object.admission, AdmissionRecord::Refused { .. }))
        .count();
    let unresolved = objects.len() - admitted - partial - refused;
    Catalog {
            collection_start_ns: None,
            collection_end_ns: None,
        lowering: None,
        scan_status: "complete",
        enumerated: 2,
        selected: 2,
        scanned: 2,
        maps_matched: 0,
        unexamined: 0,
        unexamined_objects: 0,
        snapshots_unavailable: 0,
        attribution_losses: BTreeMap::new(),
        cap: MAX_SCAN_PIDS,
        scan_ms: 7,
        wall_ms: None,
        processes: vec![
            ProcessRecord {
                application: InspectApplicationResult::Unknown(
                    InspectIdentityUnknown::NotExamined,
                ),
                complete_scan: None,
                hints_examined: true,
                pid: 100,
                status: MemberStatus::Scanned,
                work_disposition: MemberWorkDisposition::NoBudgetStop,
                own_work: 0,
                objects: vec![0],
                generation: None,
            },
            ProcessRecord {
                application: InspectApplicationResult::Unknown(
                    InspectIdentityUnknown::NotExamined,
                ),
                complete_scan: None,
                hints_examined: true,
                pid: 200,
                status: MemberStatus::Scanned,
                work_disposition: MemberWorkDisposition::NoBudgetStop,
                own_work: 0,
                objects: if objects.len() > 1 { vec![1] } else { vec![] },
                generation: None,
            },
        ],
        objects,
        relationships: Vec::new(),
        admission: AdmissionSummary {
            uncorroborated_candidates: 0,
            module_ambiguous: 0,
            admitted,
            partial,
            refused,
            unresolved,
        },
        admission_scope: AdmissionScope::Shared,
        skipped: Vec::new(),
        notes: Vec::new(),
        excluded: Vec::new(),
        exclude_inputs: Vec::new(),
        explanation: None,
        stage_timings: StageTimings::new(),
        read_ns: Default::default(),
        sweep_digests: BTreeMap::new(),
        seen: Default::default(),
        unchanged: Default::default(),
        stopped: false,
    }
}

#[test]
fn system_catalog_reports_excluded_files_and_unmatched_inputs() {
    let mut catalog = catalog_with(Vec::new());
    catalog.excluded = vec![crate::discovery::scan::ExcludedRecord {
        pid: 100,
        path: "/opt/libp11-kit.so.0.4.8".into(),
        dev: 42,
        ino: 1001,
        via: PathBuf::from("libp11-kit.so.0"),
    }];
    catalog.exclude_inputs = vec![
        PathBuf::from("libp11-kit.so.0"),
        PathBuf::from("libnothing.so"),
    ];
    let text = render_text(&catalog);
    assert!(text.contains("Excluded by you (1 file):"), "{text}");
    assert!(
        text.contains(
            "/opt/libp11-kit.so.0.4.8: excluded by you (device 42 inode 1001, 1 process mapped it)"
        ),
        "{text}"
    );
    assert!(
        text.contains("Unmatched exclusions (1): libnothing.so"),
        "{text}"
    );
    let document = render_json(&catalog);
    assert_eq!(
        document["excluded_modules"][0]["path"],
        "/opt/libp11-kit.so.0.4.8"
    );
    assert_eq!(document["excluded_modules"][0]["processes"], 1);
    assert_eq!(document["unmatched_excludes"][0], "libnothing.so");
    // Silent when no exclusions ran: no empty sections.
    let bare = catalog_with(Vec::new());
    assert!(!render_text(&bare).contains("Excluded by you"));
    assert!(render_json(&bare).get("excluded_modules").is_none());
    assert!(render_json(&bare).get("unmatched_excludes").is_none());
}

/// The numbers of a container that ended go to the next one: two files with the same
/// bytes. One file goes on under the numbers of another container.
#[test]
fn one_path_with_two_files_is_told_by_their_identity() {
    let numbers = |inode| crate::discovery::identity::KernelFileIdentity::scripted(8, 1, inode);
    for (identities, inode, expected) in [([51, 52], 51, 1), ([51, 51], 52, 0)] {
        let mut two = [100, 200].map(|pid| {
            let admission = AdmissionRecord::Unresolved { reasons: Vec::new() };
            object("/opt/same.so", 51, Some("cc"), pid, admission)
        });
        two[0].identity = Some(numbers(identities[0]));
        two[1].identity = Some(numbers(identities[1]));
        two[1].key.inode = inode;
        assert_eq!(build_relationships(&two).len(), expected, "{identities:?}");
    }
}
