
#[test]
fn bpf_loop_probe_loader_reaches_the_kernel() {
    // Privileged lane: loads and drops. Anywhere else the kernel still
    // answers (EPERM/ENOSYS/...); only local validation would surface a
    // non-OS error, and there is none on this path.
    for (insns, name) in [
        (&BPF_LOOP_CONTROL_INSNS[..], BPF_LOOP_CONTROL_NAME),
        (&BPF_LOOP_PROBE_INSNS[..], BPF_LOOP_PROBE_NAME),
    ] {
        match bpf_loop_prog_load(insns, name) {
            Ok(_) => {}
            Err(error) => assert!(
                error.raw_os_error().is_some(),
                "{name} load must reach the kernel: {error}"
            ),
        }
    }
}

/// Real verifier log for the bare `call 181` probe on a kernel that
/// knows the helper (dev-host capture, load errno EACCES): the verifier
/// names `bpf_loop#181`, then rejects the uninitialized call registers.
const BPF_LOOP_LOG_HELPER_RESOLVED: &str = "0: R1=ctx() R10=fp0\n\
         0: (85) call bpf_loop#181\n\
         R2 !read_ok\n\
         processed 1 insns (limit 1000000) max_states_per_insn 0 total_states 1 peak_states 1 mark_read 0\n";
/// Real verifier log for the same probe on a kernel without the helper
/// (5.15.221 capture, load errno EINVAL): the call target stays unknown.
const BPF_LOOP_LOG_HELPER_UNKNOWN: &str = "0: (85) call unknown#181\n\
         invalid func unknown#181\n\
         processed 1 insns (limit 1000000) max_states_per_insn 0 total_states 0 peak_states 0 mark_read 0\n";

#[test]
fn bpf_loop_probe_bytes_are_call_181_then_exit() {
    // The helper-identity probe: `call 181; exit`, two instructions.
    assert_eq!(BPF_LOOP_PROBE_INSNS.len(), 16);
    assert_eq!(
        &BPF_LOOP_PROBE_INSNS[..],
        &[
            0x85, 0x00, 0x00, 0x00, 0xb5, 0x00, 0x00, 0x00, // call 181
            0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // exit
        ]
    );
    assert_eq!(BPF_LOOP_CONTROL_INSNS.len(), 16);
    assert_eq!(BPF_LOOP_CONTROL_INSNS[0], 0xb7, "MOV64_IMM r0, 0");
    assert_eq!(BPF_LOOP_CONTROL_INSNS[8], 0x95, "EXIT");
    for name in [BPF_LOOP_PROBE_NAME, BPF_LOOP_CONTROL_NAME] {
        assert!(name.len() < 16);
        assert!(
            name.bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'.'),
            "kernel object-name charset: {name}"
        );
    }
    assert_eq!(size_of::<BpfLoopProgAttr>(), 152);
    assert_eq!(
        std::mem::offset_of!(BpfLoopProgAttr, expected_attach_type),
        68
    );
    assert_eq!(std::mem::offset_of!(BpfLoopProgAttr, prog_btf_fd), 72);
    // UAPI numbers (linux/bpf.h): PROG_LOAD is 5, KPROBE is 2.
    assert_eq!(BPF_PROG_LOAD, 5);
    assert_eq!(BPF_PROG_TYPE_KPROBE, 2);
}

#[test]
fn bpf_loop_probe_log_words_grant_presence_on_resolved_helper() {
    use std::io;
    let os = io::Error::from_raw_os_error;
    // A loaded probe proves availability outright, whatever the log says.
    for log in ["", BPF_LOOP_LOG_HELPER_UNKNOWN] {
        for control in [Ok(()), Err(os(libc::EPERM))] {
            assert_eq!(
                classify_bpf_loop_probe_with_log(&control, &Ok(()), log),
                BpfLoopVerdict::Available
            );
        }
    }
    // The real 7.0 capture: EACCES, but the verifier named bpf_loop#181,
    // so the kernel resolved the helper.
    match classify_bpf_loop_probe_with_log(
        &Ok(()),
        &Err(os(libc::EACCES)),
        BPF_LOOP_LOG_HELPER_RESOLVED,
    ) {
        BpfLoopVerdict::Available => {}
        verdict => panic!("resolved-helper log must prove Available, got {verdict:?}"),
    }
    // The helper name without `invalid func` proves presence whatever
    // errno the bare call drew.
    for errno in [libc::EPERM, libc::EINVAL, libc::E2BIG] {
        match classify_bpf_loop_probe_with_log(
            &Ok(()),
            &Err(os(errno)),
            BPF_LOOP_LOG_HELPER_RESOLVED,
        ) {
            BpfLoopVerdict::Available => {}
            verdict => {
                panic!("errno {errno} must not hide a resolved helper, got {verdict:?}")
            }
        }
    }
}

#[test]
fn bpf_loop_probe_log_words_prove_absence_only_on_invalid_func_with_control() {
    use std::io;
    let os = io::Error::from_raw_os_error;
    // The errno alone never proves absence: an empty log defers even for
    // EINVAL with a loaded control.
    match classify_bpf_loop_probe_with_log(&Ok(()), &Err(os(libc::EINVAL)), "") {
        BpfLoopVerdict::Unknown(detail) => assert!(detail.contains("unexpectedly"), "{detail}"),
        verdict => panic!("errno without log words must defer, got {verdict:?}"),
    }
    // The real 5.15 capture: `invalid func` with a loaded control proves
    // the kernel cannot run counter bank objects. The detail keeps the
    // refusal wording; the raw log never surfaces.
    match classify_bpf_loop_probe_with_log(
        &Ok(()),
        &Err(os(libc::EINVAL)),
        BPF_LOOP_LOG_HELPER_UNKNOWN,
    ) {
        BpfLoopVerdict::Unavailable(detail) => {
            assert!(detail.contains("helper 181"), "{detail}");
            assert!(detail.contains("5.17"), "{detail}");
            assert!(!detail.contains("unknown#181"), "{detail}");
            assert!(!detail.contains("processed 1 insns"), "{detail}");
            assert!(!detail.contains('\n'), "{detail}");
        }
        verdict => panic!("invalid-func log must prove Unavailable, got {verdict:?}"),
    }
    // The log words dominate the errno: `invalid func` refuses even when
    // the bare call drew something other than EINVAL.
    match classify_bpf_loop_probe_with_log(
        &Ok(()),
        &Err(os(libc::EACCES)),
        BPF_LOOP_LOG_HELPER_UNKNOWN,
    ) {
        BpfLoopVerdict::Unavailable(detail) => {
            assert!(detail.contains("helper 181"), "{detail}")
        }
        verdict => panic!("invalid-func log must refuse whatever the errno, got {verdict:?}"),
    }
    // `invalid func` proves nothing when the control itself failed:
    // privilege or the environment refused, not the kernel.
    for errno in [libc::EPERM, libc::EACCES, libc::ENOSYS] {
        match classify_bpf_loop_probe_with_log(
            &Err(os(errno)),
            &Err(os(libc::EINVAL)),
            BPF_LOOP_LOG_HELPER_UNKNOWN,
        ) {
            BpfLoopVerdict::Unknown(detail) => assert!(detail.contains("unproven"), "{detail}"),
            verdict => panic!("errno {errno} control failure must defer, got {verdict:?}"),
        }
    }
}

#[test]
fn bpf_loop_probe_log_words_defer_without_proof() {
    use std::io;
    let os = io::Error::from_raw_os_error;
    // A truncated log proves nothing, even for EINVAL with a loaded
    // control.
    match classify_bpf_loop_probe_with_log(
        &Ok(()),
        &Err(os(libc::EINVAL)),
        "0: R1=ctx() R10=fp0\n0: (85) call ",
    ) {
        BpfLoopVerdict::Unknown(detail) => assert!(detail.contains("unexpectedly"), "{detail}"),
        verdict => panic!("truncated log must defer, got {verdict:?}"),
    }
    // Unrecognized words defer as well; the detail stays a finite
    // sentence over the errno, never the raw log.
    match classify_bpf_loop_probe_with_log(
        &Ok(()),
        &Err(os(libc::EACCES)),
        "some future verifier wording without either marker\n",
    ) {
        BpfLoopVerdict::Unknown(detail) => {
            assert!(detail.contains("unexpectedly"), "{detail}");
            assert!(!detail.contains("marker"), "{detail}");
            assert!(!detail.contains('\n'), "{detail}");
        }
        verdict => panic!("unrecognized log must defer, got {verdict:?}"),
    }
    // A failed control defers whatever the probe drew, with no log at all.
    for errno in [libc::EPERM, libc::EACCES] {
        match classify_bpf_loop_probe_with_log(&Err(os(errno)), &Err(os(errno)), "") {
            BpfLoopVerdict::Unknown(detail) => assert!(detail.contains("unproven"), "{detail}"),
            verdict => panic!("errno {errno} control failure must defer, got {verdict:?}"),
        }
    }
    // `invalid func` wins over a named helper: a log carrying both still
    // refuses when the control loaded.
    match classify_bpf_loop_probe_with_log(
        &Ok(()),
        &Err(os(libc::EINVAL)),
        "0: (85) call bpf_loop#181\ninvalid func bpf_loop#181\n",
    ) {
        BpfLoopVerdict::Unavailable(detail) => {
            assert!(detail.contains("helper 181"), "{detail}")
        }
        verdict => panic!("invalid func must win over a named helper, got {verdict:?}"),
    }
}

#[test]
fn bpf_loop_probe_log_words_defer_on_program_type_refusal() {
    use std::io;
    let os = io::Error::from_raw_os_error;
    // A kernel that knows helper 181 but forbids it for this program
    // type names `bpf_loop#181` (from its static helper table) and
    // refuses in the same log: `unknown func` on v5.17-v6.6,
    // `cannot use helper` on v6.12. The name alone must not prove
    // availability; both wordings defer to the real load, which
    // rejects loudly if the helper is truly unusable.
    for log in [
        "0: (85) call bpf_loop#181\nunknown func bpf_loop#181\n",
        "0: (85) call bpf_loop#181\nprogram of this type cannot use helper bpf_loop#181\n",
    ] {
        match classify_bpf_loop_probe_with_log(&Ok(()), &Err(os(libc::EINVAL)), log) {
            BpfLoopVerdict::Unknown(detail) => {
                assert!(detail.contains("unexpectedly"), "{detail}");
                assert!(!detail.contains("unknown func"), "{detail}");
                assert!(!detail.contains("cannot use helper"), "{detail}");
                assert!(!detail.contains('\n'), "{detail}");
            }
            verdict => panic!("program-type refusal must defer, got {verdict:?} for {log:?}"),
        }
    }
}

/// Live helper-identity verdict: where the running kernel predates 5.17
/// the real probe must prove Unavailable, elsewhere Available. Requires
/// BPF privilege; the running kernel only picks the expected verdict,
/// never the verdict itself. A vendor backport can make this
/// version-keyed expectation false-fail; product code never reads the
/// version and takes the fast path wherever the probe proves the helper.
#[test]
#[ignore = "requires BPF privilege; asserts the live helper-181 verdict"]
fn bpf_loop_probe_reports_helper_presence_on_live_kernel() {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .expect("read the running kernel release");
    let release = release.trim();
    let (major, minor) =
        crate::doctor::parse_major_minor(release).expect("parse the running kernel release");
    let modern = (major, minor) >= (5, 17);
    match kernel_bpf_loop_probe() {
        BpfLoopVerdict::Available => {
            assert!(modern, "helper 181 resolved below 5.17 ({release})")
        }
        BpfLoopVerdict::Unavailable(detail) => {
            assert!(!modern, "helper 181 missing on {release}: {detail}")
        }
        BpfLoopVerdict::Unknown(detail) => {
            panic!("live probe needs BPF privilege, got Unknown: {detail}")
        }
    }
}

/// The seal-linkage predicate links only the actually loaded journal
/// pair: both roots present. Extra programs never unlink a present pair
/// (object validity is the inventory seams' job, not the predicate's),
/// while ordinary and empty inventories stay unlinked.
#[test]
fn journal_pair_present_links_only_the_loaded_pair() {
    use super::journal_pair_present;
    use std::collections::BTreeSet;
    assert!(journal_pair_present(&BTreeSet::from([
        "p11_entry_journal",
        "p11_return_journal",
    ])));
    assert!(journal_pair_present(&BTreeSet::from([
        "p11_entry_journal",
        "p11_return_journal",
        "p11_entry",
        "task_newtask",
    ])));
    assert!(!journal_pair_present(&BTreeSet::from([
        "p11_entry",
        "p11_return",
    ])));
    assert!(!journal_pair_present(&BTreeSet::new()));
}

/// The predicate over real object inventories: the ordinary embedded
/// object carries no journal root, so a seal over it derives unlinked;
/// the production journal object carries both roots, so a seal over it
/// derives linked. Omitted-object builds assert the omission and skip
/// (the scripted twin above pins the predicate either way).
#[test]
fn seal_derivation_reads_real_object_inventories() {
    use super::journal_pair_present;
    use std::collections::BTreeSet;
    let ordinary = aya_obj::Object::parse(crate::EBPF_OBJECT).expect("ordinary bytes parse");
    let names: BTreeSet<&str> = ordinary.programs.keys().map(String::as_str).collect();
    assert!(names.contains("p11_entry") && names.contains("p11_return"));
    assert!(
        !journal_pair_present(&names),
        "no journal pair seals unlinked"
    );
    if env!("P11SCOPE_JOURNAL_ENABLED") != "1" {
        assert_eq!(env!("P11SCOPE_JOURNAL_OUTPUTS"), "");
        return;
    }
    let journal =
        aya_obj::Object::parse(super::journal::journal_object()).expect("journal bytes parse");
    let names: BTreeSet<&str> = journal.programs.keys().map(String::as_str).collect();
    assert!(
        journal_pair_present(&names),
        "the loaded journal pair seals linked"
    );
}

/// Partial attach seals unlinked, either root missing: the derivation
/// side of the partial-attach twin. Naming the missing root stays the
/// inventory seams' job (covered beside this test).
#[test]
fn journal_pair_present_requires_both_roots() {
    use super::journal_pair_present;
    use std::collections::BTreeSet;
    for present in ["p11_entry_journal", "p11_return_journal"] {
        assert!(
            !journal_pair_present(&BTreeSet::from([present])),
            "{present} alone must not link"
        );
    }
}

/// The reason side of the partial-attach twin, entry-missing direction:
/// planting only the return root names the missing entry root. (The
/// return-missing direction is pinned by 6.06a's
/// `journal_flavor_refuses_pair_missing_from_inventory`; the
/// production-bytes twin covers both directions when built.)
#[test]
fn missing_journal_entry_root_is_named() {
    let mut one = aya_obj::Object::parse(crate::EBPF_OBJECT).expect("ordinary bytes parse");
    let program = one
        .programs
        .values()
        .next()
        .expect("ordinary bytes carry programs")
        .clone();
    one.programs
        .insert("p11_return_journal".to_string(), program);
    let error = super::journal::journal_flavor_from_parsed(&one).unwrap_err();
    let text = format!("{error:#}");
    assert!(
        text.contains("missing journal roots p11_entry_journal"),
        "{text}"
    );
}

/// The one production seal derives its linkage from the actually loaded
/// journal pair: both roots present links, anything less seals unlinked.
/// A literal or copied flag must not create production authority; the
/// live BPF seal needs privilege, so this pins the derivation call (plus
/// the construction counts and fences) in the production sealer instead.
#[test]
fn production_seal_derives_journal_linkage() {
    let production = crate::test_support::split_sources::production("src/attach.rs");
    let start = production
        .find("pub(crate) fn seal_attached_subset_native(")
        .expect("production sealer present");
    let end = production[start..]
        .find("impl AttachedSemanticSet {")
        .expect("attachment impl follows the production sealer");
    let body = &production[start..start + end];
    assert!(
        body.contains("journal_pair_present("),
        "production seal must derive linkage from the loaded pair"
    );
    assert!(
        !body.contains("journal_linked: false"),
        "production seal must not carry an unlinked literal"
    );
    assert!(
        !body.contains("journal_linked: true"),
        "production seal must never mark the attachment journal-linked"
    );
    // The one production seal: this sealer holds one attachment
    // construction, and the file holds exactly one more, inside the
    // fenced test sealer. (The definition, impl headers and the
    // resealer's destructuring `let` use other shapes.)
    assert_eq!(
        body.matches("= AttachedSemanticSet {").count(),
        1,
        "the production sealer builds the attachment once"
    );
    assert_eq!(
        production.matches("= AttachedSemanticSet {").count(),
        2,
        "no second attachment construction may appear"
    );
    let fence = production
        .find("pub(crate) fn seal_attached_subset_with(")
        .expect("test sealer present");
    let gate_line = production[..fence].lines().next_back().unwrap_or("");
    assert_eq!(gate_line, "#[cfg(test)]", "test sealer stays fenced");
    let mut constructions = production.match_indices("= AttachedSemanticSet {");
    let (first, _) = constructions.next().expect("first construction present");
    let (second, _) = constructions.next().expect("second construction present");
    assert!(
        (first >= start && first < start + end) || (second >= start && second < start + end),
        "one construction is the production seal"
    );
    let with_end = production[fence..]
        .find("pub(crate) fn seal_test_attachment(")
        .expect("next root sealer follows the test sealer");
    assert!(
        (first >= fence && first < fence + with_end)
            || (second >= fence && second < fence + with_end),
        "the other construction is the fenced test seal"
    );
    // Neither attachment impl block builds `Self`: construction
    // happens only in the two sealers above.
    for (open, close, anchor) in [
        (
            "impl AttachedSemanticSet {",
            "/// One Session's retained drain producers",
            "fn journal_linked(",
        ),
        (
            "impl AttachedSemanticSet {\n    pub(super) fn validate_with(",
            "pub(crate) const SHARED_SCOPE_DISCOVERY_BYTES",
            "fn validate_with(",
        ),
    ] {
        let impl_start = production
            .find(open)
            .unwrap_or_else(|| panic!("{anchor} impl present"));
        let impl_end = production[impl_start..]
            .find(close)
            .unwrap_or_else(|| panic!("next item follows the {anchor} impl"));
        let impl_body = &production[impl_start..impl_start + impl_end];
        assert!(
            impl_body.contains(anchor),
            "impl slice covers the {anchor} impl"
        );
        assert!(
            !impl_body.contains("Self {"),
            "the {anchor} impl builds no attachment"
        );
    }
}

/// The only production `SessionDrainProducers` constructor derives its
/// linkage from the Session's retained sealed fact: a sealed attachment
/// carries its derived linkage to the drain, while a never-sealed
/// session drains unlinked. The live guard reads this flag (via
/// `AttestedSemanticLane::initialize_joint` and `prepare_joint_births`),
/// so a literal here would install Joint feeds on wedged lanes; the live
/// drain needs privilege, so this pins the derivation (plus the
/// constructor counts and fences) in the production drain instead.
#[test]
fn production_drain_derives_journal_linkage() {
    let production = crate::test_support::split_sources::production("src/attach.rs");
    let start = production
        .find("pub(crate) fn drain_producers(")
        .expect("production drain present");
    let end = production[start..]
        .find("pub fn event_drain(")
        .expect("next drain follows the producers drain");
    let body = &production[start..start + end];
    assert!(
        body.contains("self.sealed_journal_linked"),
        "production producers must derive linkage from the retained sealed fact"
    );
    assert!(
        !body.contains("journal_linked: false"),
        "production producers must not carry an unlinked literal"
    );
    assert!(
        !body.contains("journal_linked: true"),
        "production producers must never mark the lane journal-linked"
    );
    // The one production constructor: besides the struct definition
    // and its impl header, the only `SessionDrainProducers {` site is
    // this drain. The `Self`-form test pairs sit below, fenced.
    assert!(
        production.contains("pub(crate) struct SessionDrainProducers {"),
        "producers definition present"
    );
    assert!(
        production.contains("impl SessionDrainProducers {"),
        "producers impl present"
    );
    assert!(
        body.contains("SessionDrainProducers {"),
        "the drain builds through the one production constructor"
    );
    assert_eq!(
        production.matches("SessionDrainProducers {").count(),
        3,
        "no second production producers constructor may appear"
    );
    // Every `Self`-form constructor in the producers impl is fenced:
    // one `#[cfg(test)]` per `Self` literal (the linked and unlinked
    // test pairs, discounting their `-> Self` signatures). A
    // production `Self` constructor would break the balance; a fenced
    // test one keeps it.
    let impl_start = production
        .find("impl SessionDrainProducers {")
        .expect("producers impl present");
    let impl_end = production[impl_start..]
        .find("pub(super) fn journal_pair_present(")
        .expect("next item follows the producers impl");
    let impl_body = &production[impl_start..impl_start + impl_end];
    assert!(
        impl_body.contains("fn test_pair(") && impl_body.contains("fn test_pair_unlinked("),
        "impl slice covers both test pairs"
    );
    let literals = impl_body.matches("Self {").count() - impl_body.matches("-> Self {").count();
    assert_eq!(
        literals,
        impl_body.matches("#[cfg(test)]").count(),
        "every Self-form producers constructor is test-fenced"
    );
    assert!(
        literals >= 2,
        "both test pairs still construct through Self"
    );
}

use std::collections::BTreeSet;

/// Attested provider scene for the production seal-to-drain twins: a
/// genuinely attested two-slot subset over a pinned provider copy, with
/// the retained/static sides the production seal validates. The
/// scheduling/retention construction mirrors `seal_test_attachment`
/// (real attach scheduling, only link I/O scripted); the seal itself
/// goes through the production core, never the test sealer.
struct SealDrainScene {
    _dir: tempfile::TempDir,
    subset: crate::inventory_semantics::AttestedSubset,
    pins: crate::discovery::identity::PinnedObjects,
    domain: crate::attach::capture::NativeDomainId,
    retained: BTreeMap<u32, super::RetainedStaticTarget>,
    owned: BTreeSet<super::StaticEndpoint>,
}

impl SealDrainScene {
    fn attest() -> Self {
        use p11scope_manifest::identity::{inspect_file, mapping_file_key, open_object};
        use p11scope_manifest::manifest::*;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("provider.so");
        std::fs::copy("/bin/true", &path).unwrap();
        let file = open_object(&path).unwrap();
        let inspected = inspect_file(&file).unwrap();
        let mapping = mapping_file_key(&file).unwrap();
        let start = inspected
            .executable_ranges
            .iter()
            .find(|(a, b)| b - a > 2)
            .unwrap()
            .0;
        let offsets = [start, start + 1];
        let functions =
            match pkcs11_module::tables_for(pkcs11_module::Surface::LegacyFunctionList {
                version: cryptoki_sys::CK_VERSION {
                    major: 2,
                    minor: 40,
                },
            }) {
                pkcs11_module::TableSet::Walk(spans) => spans
                    .iter()
                    .flat_map(|span| span.fields())
                    .map(|field| {
                        let resolution = match field.name {
                            "C_SignInit" => Resolution::Resolved {
                                object: 0,
                                file_offset: offsets[0],
                            },
                            "C_Sign" => Resolution::Resolved {
                                object: 0,
                                file_offset: offsets[1],
                            },
                            _ => Resolution::NullPointer,
                        };
                        FunctionRecord {
                            name: field.name.into(),
                            resolution,
                        }
                    })
                    .collect(),
                _ => panic!("2.40 is a full standard table"),
            };
        let path = path.to_str().unwrap().to_string();
        let manifest = Manifest {
            schema: SCHEMA.into(),
            module_path: path.clone(),
            objects: vec![ObjectRecord {
                id: 0,
                path: path.clone(),
                identity: inspected.identity.clone(),
            }],
            provenance_objects: vec![ProvenanceObject {
                path,
                device_major: mapping.device_major,
                device_minor: mapping.device_minor,
                inode: mapping.inode,
                identity: inspected.identity,
            }],
            interface_list: Acquisition::Absent,
            surfaces: vec![SurfaceRecord {
                source: SurfaceSource::LegacyFunctionList,
                acquisition: Acquisition::Ok,
                version: Some(Version {
                    major: 2,
                    minor: 40,
                }),
                walk: WalkOutcome::Full,
                functions,
            }],
            vendor_interfaces: Vec::new(),
            alias_groups: Vec::new(),
            selection_evidence: Default::default(),
            getters: Vec::new(),
        };
        assert!(crate::manifest_input::validate_structure(&manifest).is_empty());
        let pinning = crate::discovery::identity::pin_manifest_objects_deferred(&manifest).unwrap();
        assert!(pinning.stale.is_empty());
        let pins = pinning.pins;
        let operator = dir.path().join("operator-input.json");
        std::fs::write(&operator, serde_json::to_vec(&manifest).unwrap()).unwrap();
        let mut engine =
            crate::discovery::engine::inventory_coordinator::semantics::engine_for_test(
                Vec::new(),
                Vec::new(),
                pins.clone(),
            );
        let prepared =
            crate::discovery::engine::inventory_coordinator::semantics::prepare_attested_subset(
                &mut engine,
                std::slice::from_ref(&operator),
            );
        let subset = prepared.subset.expect("nonempty validated operator subset");
        assert_eq!(subset.plan().slots.len(), 2);
        let domain = crate::attach::capture::NativeDomainId::mint();
        let outcome = super::attach_targets_with(
            subset.plan().slots.as_slice(),
            super::CapturePolicy::Allowlisted,
            false,
            |slot| Ok(subset.pins().abi_for(slot.object).unwrap()),
            |_, _, _| Ok(()),
            |_| Some(1),
        )
        .unwrap();
        let targets = subset
            .plan()
            .slots
            .iter()
            .map(|slot| {
                (
                    slot.index,
                    (
                        subset.pins().attach_path_for(slot.object).unwrap(),
                        subset.pins().abi_for(slot.object).unwrap(),
                    ),
                )
            })
            .collect();
        let mut retained = BTreeMap::new();
        super::retain_from_successful(
            &mut retained,
            &subset.plan().slots,
            &targets,
            &outcome.successful,
        );
        let owned = outcome.successful;
        Self {
            _dir: dir,
            subset,
            pins,
            domain,
            retained,
            owned,
        }
    }

    /// Split the scene for factory twins: the attested subset plus
    /// the tempdir that must outlive the start (pins reference it).
    fn into_subset(
        self,
    ) -> (
        crate::inventory_semantics::AttestedSubset,
        tempfile::TempDir,
    ) {
        let Self { _dir, subset, .. } = self;
        (subset, _dir)
    }

    /// Seal through the production core over `programs` with a scripted
    /// mint. Only the loaded-inventory read and the attach-cell mint are
    /// substituted native I/O; validation, linkage derivation and
    /// construction are production.
    fn seal(
        self,
        programs: &BTreeSet<&str>,
        mint: impl FnOnce() -> anyhow::Result<u64>,
    ) -> std::result::Result<super::AttachedSemanticSet, SemanticRefusal> {
        let Self {
            subset,
            pins,
            domain,
            retained,
            owned,
            _dir: _,
        } = self;
        super::seal_attached_subset_from_programs(
            subset,
            domain,
            super::CapturePolicy::Allowlisted,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
            &retained,
            &owned,
            |id| pins.retain_inventory_target(id).ok(),
            programs,
            mint,
        )
    }

    /// Seal through the production core with scripted seal inputs, for
    /// the refusal twin: the descriptors/policy refusal still reaches
    /// production validation before any mint.
    fn seal_with_inputs(
        self,
        programs: &BTreeSet<&str>,
        policy: super::CapturePolicy,
        descriptors: anyhow::Result<Vec<super::SlotSemantics>>,
        mint: impl FnOnce() -> anyhow::Result<u64>,
    ) -> std::result::Result<super::AttachedSemanticSet, SemanticRefusal> {
        let Self {
            subset,
            pins,
            domain,
            retained,
            owned,
            _dir: _,
        } = self;
        super::seal_attached_subset_from_programs(
            subset,
            domain,
            policy,
            descriptors,
            &retained,
            &owned,
            |id| pins.retain_inventory_target(id).ok(),
            programs,
            mint,
        )
    }
}

/// Linked seal drains linked: the production core seals linked over a
/// loaded inventory carrying both journal roots, retention keeps the
/// sealed fact, and the production drain derivation returns linked. The
/// sealed generation observes the scripted mint exactly once.
#[test]
fn sealed_journal_pair_drains_linked() {
    let scene = SealDrainScene::attest();
    let programs = BTreeSet::from([
        "p11_entry",
        "p11_return",
        "p11_entry_journal",
        "p11_return_journal",
        "task_newtask",
    ]);
    let minted = std::cell::Cell::new(0u32);
    let attached = scene
        .seal(&programs, || {
            minted.set(minted.get() + 1);
            Ok(41)
        })
        .expect("a valid subset seals");
    assert!(
        attached.journal_linked(),
        "the loaded journal pair seals linked"
    );
    assert_eq!(
        attached.generation(),
        41,
        "the seal observes the scripted mint"
    );
    assert_eq!(minted.get(), 1, "one successful seal mints once");
    let mut cell = None;
    super::retain_sealed_linkage(&mut cell, &attached);
    assert_eq!(cell, Some(true), "retention keeps the sealed fact");
    assert!(
        super::drain_linkage_from_sealed(cell),
        "the sealed journal pair drains linked"
    );
}

/// Preflight-only twin: a present journal pair never widens the
/// seal guards. Even with both journal roots in the loaded
/// inventory, a non-allowlisted (forced) activation policy refuses
/// at production validation before any mint, so doctor-reported
/// availability can never become seal authority on its own.
#[test]
fn journal_pair_presence_never_bypasses_seal_guards() {
    let programs = BTreeSet::from([
        "p11_entry",
        "p11_return",
        "p11_entry_journal",
        "p11_return_journal",
        "task_newtask",
    ]);
    for policy in [
        super::CapturePolicy::AggregateOnly,
        super::CapturePolicy::UnsafeUnvalidatedMetadata,
    ] {
        let scene = SealDrainScene::attest();
        let minted = std::cell::Cell::new(0u32);
        let refused = scene.seal_with_inputs(
            &programs,
            policy,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
            || {
                minted.set(minted.get() + 1);
                Ok(41)
            },
        );
        assert!(
            matches!(
                refused,
                Err(SemanticRefusal::Attachment(
                    crate::inventory_semantics::AttachmentSite::SealDomainPolicy
                ))
            ),
            "forced activation under {policy:?} must refuse at the seal gate: {refused:?}"
        );
        assert_eq!(minted.get(), 0, "a refused seal never mints");
    }
}

/// Ordinary seal drains unlinked: the production core seals unlinked over
/// the real ordinary object inventory (no journal root), and the retained
/// fact drains unlinked.
#[test]
fn sealed_ordinary_inventory_drains_unlinked() {
    let scene = SealDrainScene::attest();
    let ordinary = aya_obj::Object::parse(crate::EBPF_OBJECT).expect("ordinary bytes parse");
    let programs: BTreeSet<&str> = ordinary.programs.keys().map(String::as_str).collect();
    let minted = std::cell::Cell::new(0u32);
    let attached = scene
        .seal(&programs, || {
            minted.set(minted.get() + 1);
            Ok(43)
        })
        .expect("a valid subset seals");
    assert!(
        !attached.journal_linked(),
        "the ordinary inventory seals unlinked"
    );
    assert_eq!(
        attached.generation(),
        43,
        "the seal observes the scripted mint"
    );
    assert_eq!(minted.get(), 1, "one successful seal mints once");
    let mut cell = None;
    super::retain_sealed_linkage(&mut cell, &attached);
    assert_eq!(cell, Some(false), "retention keeps the sealed fact");
    assert!(
        !super::drain_linkage_from_sealed(cell),
        "the ordinary seal drains unlinked"
    );
}
