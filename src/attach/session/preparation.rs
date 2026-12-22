//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/session.rs

use super::*;

impl Session {
    #[allow(clippy::too_many_arguments)]
    pub(in crate::attach) fn prepare_inner_unlinked(
        scope: &Scope,
        policy: CapturePolicy,
        pause_key: Option<PauseKey>,
        ring_bytes: Option<u32>,
        owned_child: Option<&OwnedChild>,
        backend: AttachBackend,
        selected: Option<&crate::process::PidPin>,
        counter: Option<&counter_banks::CounterSpec>,
        journal: Option<&journal::JournalSpec>,
        track_short_lived: bool,
        count_only_armed: bool,
        stats_slots: Option<u32>,
    ) -> Result<(Self, instance::PreparedInstanceTracking)> {
        match (counter, journal) {
            (None, None) => Self::prepare_inner_unlinked_with_object(
                scope,
                policy,
                pause_key,
                ring_bytes,
                owned_child,
                backend,
                selected,
                None,
                None,
                track_short_lived,
                count_only_armed,
                stats_slots,
            ),
            (Some(spec), None) => {
                let prepared = spec.prepare(backend)?;
                Self::prepare_inner_unlinked_with_object(
                    scope,
                    policy,
                    pause_key,
                    ring_bytes,
                    owned_child,
                    backend,
                    selected,
                    Some(prepared),
                    None,
                    track_short_lived,
                    count_only_armed,
                    stats_slots,
                )
            }
            (None, Some(spec)) => {
                let prepared = spec.prepare()?;
                Self::prepare_inner_unlinked_with_object(
                    scope,
                    policy,
                    pause_key,
                    ring_bytes,
                    owned_child,
                    backend,
                    selected,
                    None,
                    Some(prepared),
                    track_short_lived,
                    count_only_armed,
                    stats_slots,
                )
            }
            (Some(_), Some(_)) => {
                bail!("journal preparation refuses alongside counter preparation: select one")
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "private common preparation adds a closed unselected object profile"
    )]
    pub(in crate::attach) fn prepare_inner_unlinked_with_object(
        scope: &Scope,
        policy: CapturePolicy,
        pause_key: Option<PauseKey>,
        ring_bytes: Option<u32>,
        owned_child: Option<&OwnedChild>,
        backend: AttachBackend,
        selected: Option<&crate::process::PidPin>,
        counter: Option<counter_banks::CounterPreparation<'_>>,
        journal: Option<journal::JournalPreparation<'_>>,
        track_short_lived: bool,
        count_only_armed: bool,
        stats_slots: Option<u32>,
    ) -> Result<(Self, instance::PreparedInstanceTracking)> {
        if counter.is_some() && journal.is_some() {
            bail!("journal preparation refuses alongside counter preparation: select one");
        }
        // The bytes rule before anything loads or attaches: a stale or
        // mismatched embedded object refuses here with both values named.
        // Counter sessions check their own object's flavor, never the
        // Detailed bytes, and journal sessions check the journal pair.
        let flavor = match (policy.counter_mode(), journal.as_ref()) {
            (Some(mode), None) => {
                let prepared = counter
                    .as_ref()
                    .context("counter policy requires its preparation")?;
                checked_counter_flavor(mode, prepared.object)?
            }
            (None, None) => checked_embedded_flavor()?,
            (None, Some(prepared)) => journal::checked_journal_flavor(prepared.object)?,
            (Some(_), Some(_)) => {
                bail!("journal preparation refuses alongside counter preparation: select one")
            }
        };
        if policy.uses_unsafe_decoders() && !flavor.unsafe_present {
            bail!("unsafe-unvalidated-metadata policy is absent from this eBPF object");
        }
        // One dynamic-attach decision for the load flags below and every
        // later dynamic attach, so they cannot disagree. Singles sessions
        // never run the pid-filter probe (forced singles probes nothing);
        // multi sessions ask the cached functional probe.
        let dynamic_multi = match backend {
            AttachBackend::Multi => dynamic_multi_links(backend, kernel_multi_pid_filter().is_ok()),
            AttachBackend::Singles => false,
        };
        let counter_collection_generation = counter_generation::allocate()?;
        // `--ring-bytes` resizes the EVENTS ringbuf at load (aya rounds to a
        // page-sized power of two like libbpf); omission resolves to the
        // baked-in default, which is a no-op override of the ELF value.
        // The required vmlinux BTF parse populates the process-wide
        // host_btf cache, so no budgeted job tick pays the cold sysfs
        // re-read, parse, or selector scan.
        let host =
            host_btf::shared().context("loading required vmlinux BTF for typed task_newtask")?;
        let domain = if policy.wants_instance_hooks() {
            Some(capture::NativeDomainId::try_mint()?)
        } else {
            None
        };
        let roots = if counter.is_some() {
            StaticRoots::CounterBanks
        } else {
            StaticRoots::Detailed
        };
        // Journal sessions reuse Detailed roots: the journal object retains
        // every ordinary program and map, with the entry/return pair
        // swapped. The flavor check above already refused a counter/journal
        // combination, so at most one preparation selects here.
        let object = match journal.as_ref() {
            Some(prepared) => prepared.object,
            None => counter
                .as_ref()
                .map_or(crate::EBPF_OBJECT, |prepared| prepared.object),
        };
        // A journal (Joint) capture holds the joint-sized EVENTS ring
        // (currently equal to the default, never smaller): its START and
        // END records cost about 0.86 KiB a call, and the ring is read only
        // between seals. An aggregate (metrics/counter) capture writes no
        // per-call record and keeps 4 MiB; every other capture keeps the
        // default. The disclosure uses the same resolver.
        let events_bytes =
            crate::run::resolve_capture_ring_bytes(policy, journal.is_some(), ring_bytes);
        // The stash reservation follows the flag (spec §8.2): journal
        // sessions override `EVIDENCE_START` to full or one row; other
        // objects carry no such map and ignore the override.
        let evidence_start_entries = journal
            .as_ref()
            .map(|prepared| journal::evidence_start_entries(prepared.key_sizes));
        let mut ebpf = load_capture_object_bytes_with_images(
            host.btf(),
            events_bytes,
            discovery_ring_bytes(scope),
            policy.wants_instance_hooks(),
            object,
            stats_slots,
            evidence_start_entries,
        )
        .context("loading BPF object with required task storage")?;
        let native_selection =
            selected_detailed::NativeSelection::publish(&mut ebpf, scope, selected)?;
        let object_has_unsafe = flavor.unsafe_present;
        let unsafe_enabled = object_has_unsafe && policy.uses_unsafe_decoders();
        let generation_token = pause_key.map(|key| key.generation_token);
        let mut uprobe_scope = UProbeScope::AllProcesses;
        let mut stop_gate = None;
        let mut prepared_domain = None;
        let mut prepared_discovery_domain = None;
        let mut root_seed = None;
        let mut image_query = None;
        let mut prepared_instance = None;
        let mut prepared_owner_limit = None;
        let mut unpublished_mechanisms = 0u64;
        // The option served selection above; only the flags reach preparation.
        let key_sizes = journal.as_ref().is_some_and(|prepared| prepared.key_sizes);
        let journal = journal.is_some();
        let preparation =
            prepare_session_with(object_has_unsafe, roots, journal, key_sizes, |step| {
                match step {
                    SessionPreparation::ValidatePolicy => {
                        validate_policy_maps(&ebpf, object_has_unsafe)
                            .context("validating exact policy-map metadata")?;
                        validate_pid_start_tick_map(&ebpf, roots, journal)
                            .context("validating exact PID witness map metadata")?;
                        if journal {
                            journal::validate_journal_maps(&ebpf, key_sizes)
                                .context("validating exact journal map metadata")?;
                        }
                    }
                    SessionPreparation::ValidateRuntime => {
                        validate_runtime_maps(&ebpf, discovery_ring_bytes(scope))
                            .context("validating live-discovery runtime maps")?;
                        image_query::prepare_maps(&ebpf, policy.wants_instance_hooks())?;
                        // The journal object always carries its marker control
                        // map; the birth-marker feature verdict stays Detailed.
                        if !journal {
                            instance::prepare_marker_control(&ebpf, roots)?;
                        } else {
                            journal::prepare_journal_marker_control(&ebpf)?;
                        }
                        selected_detailed::validate_maps(&ebpf)?;
                    }
                    SessionPreparation::ValidateStopGate => {
                        validate_stop_gate(&ebpf).context("stop gate unavailable")?;
                        let data = stop_gate_map_data(&ebpf).context("stop gate unavailable")?;
                        stop_gate = Some(
                            StopGate::from_map_fd(data.fd().as_fd())
                                .context("stop gate unavailable")?,
                        );
                    }
                    SessionPreparation::ValidatePrograms => {
                        (if journal {
                            journal::validate_journal_inventory(&ebpf)
                        } else if roots == StaticRoots::Detailed {
                            validate_program_inventory(&ebpf, object_has_unsafe)
                        } else {
                            validate_program_inventory_with_roots(&ebpf, object_has_unsafe, roots)
                        })
                        .context("validating exact eBPF program inventory")?;
                    }
                    SessionPreparation::PublishScope => {
                        // I4: the witness binds only when the object carries
                        // its map; anything else skips the /proc read. The
                        // selected pin, or the owned child's, anchors the
                        // read against a PID reused during the object load.
                        let pid_start = if crate::scope::reads_pid_witness(
                            scope,
                            ebpf.map("PID_START_TICK").is_some(),
                        ) {
                            let pin = selected.or_else(|| owned_child.map(|child| child.pin()));
                            crate::scope::pid_start_tick_of(scope, pin)
                                .context("publishing scope and capture policy")?
                        } else {
                            None
                        };
                        // A run-tree session publishes the owned child's
                        // pause row beside the cgroup filter; unowned
                        // sessions publish no PID row.
                        crate::scope::publish(
                            &mut ebpf,
                            scope,
                            policy,
                            generation_token,
                            track_short_lived,
                            pid_start,
                            owned_child.map(|child| child.pid()),
                        )
                        .context("publishing scope and capture policy")?;
                        // Count-only arming publishes with the scope,
                        // before CONFIG freezes: armed sessions may
                        // downgrade in place, and only their BPF
                        // entries read the switch cells.
                        if count_only_armed {
                            let mut config: Array<_, u64> =
                                Array::try_from(ebpf.map_mut("CONFIG").context("CONFIG map")?)?;
                            let flags = config.get(&CFG_FLAGS, 0).context("CONFIG flags")?
                                | FLAG_COUNT_ONLY_ARMED;
                            anyhow::ensure!(
                                p11scope_ebpf_common::valid_config(flags),
                                "refusing invalid armed CONFIG {flags:#x}"
                            );
                            config.set(CFG_FLAGS, flags, 0).context("arming CONFIG")?;
                        }
                        debug_assert!(process_creation_capture_enabled(scope, policy));
                    }
                    SessionPreparation::PrepareIdentity => {
                        // Per-object gate (C1): counter sessions load the
                        // gate-free counter object even in gate-1 builds.
                        let gate = identity_gate_required(counter.is_some());
                        prepare_identity(&mut ebpf, scope, owned_child, gate)
                            .context("preparing required image identity and thread ownership")?;
                        // START metadata is immutable. Retain the same validated
                        // capacity-derived limit initialized and read back above.
                        prepared_owner_limit = Some(owner_limit_from_start(&ebpf)?);
                    }
                    SessionPreparation::PublishDescriptors => {
                        let mut semantics: Array<_, SlotSemantics> = Array::try_from(
                            ebpf.map_mut("DESCRIPTORS").context("DESCRIPTORS map")?,
                        )?;
                        publish_descriptors(
                            &mut semantics,
                            |semantics, index, value| {
                                semantics.set(index, value, 0).map_err(anyhow::Error::from)
                            },
                            |semantics| {
                                semantics
                                    .iter()
                                    .collect::<Result<Vec<_>, _>>()
                                    .map_err(anyhow::Error::from)
                            },
                        )
                        .context("publishing DESCRIPTORS")?;
                    }
                    SessionPreparation::PublishAsync => {
                        publish_async_catalog(&mut ebpf).context("publishing ASYNC_FUNCTIONS")?;
                    }
                    SessionPreparation::PublishShapes => {
                        // Embedded defaults with no vendor registry overlay:
                        // every vendor's ids publish by number through the
                        // generic unregistered path. Vendor names live only in
                        // the display-only `vendor_mechanisms` table, which
                        // never gates publication. This binary ships statically
                        // and has no config-file plumbing yet. A future task
                        // can thread a path through here without touching the
                        // publish-before-attach placement.
                        let registry =
                            pkcs11_types::mechanism_registry::MechanismRegistry::load(None)
                                .map_err(|e| anyhow!("loading mechanism registry: {e}"))?;
                        let publication = crate::shapes::publish(&mut ebpf, &registry)
                            .context("publishing MECH_SHAPE")?;
                        unpublished_mechanisms = publication.unpublished;
                    }
                    SessionPreparation::PublishAttributes => {
                        publish_attribute_catalog(&mut ebpf, unsafe_enabled)
                            .context("publishing ATTR_BOOL_BITS")?;
                    }
                    SessionPreparation::PublishObjects => {
                        publish_object_custody_maps(&mut ebpf)
                            .context("publishing OBJECT_DESCRIPTORS")?;
                    }
                    SessionPreparation::PublishJournalClasses => {
                        let mut classes: Array<_, u32> = Array::try_from(
                            ebpf.map_mut("JOURNAL_CLASSES")
                                .context("JOURNAL_CLASSES map")?,
                        )?;
                        journal::publish_journal_classes(
                            &mut classes,
                            |classes, index, value| {
                                classes.set(index, value, 0).map_err(anyhow::Error::from)
                            },
                            |classes| {
                                classes
                                    .iter()
                                    .collect::<Result<Vec<_>, _>>()
                                    .map_err(anyhow::Error::from)
                            },
                        )
                        .context("publishing JOURNAL_CLASSES")?;
                    }
                    SessionPreparation::FreezePublished => {
                        freeze_published_maps(&ebpf).context("freezing published policy maps")?;
                        // I4: the witness content publishes at PublishScope
                        // above; freeze it with the published maps exactly where
                        // the object binds births (the journal object, or a
                        // marker build's Detailed object). Validation already
                        // required the map here, so a miss errors loudly.
                        if roots == StaticRoots::Detailed
                            && pid_witness_expected(journal, cfg!(p11scope_birth_marker))
                        {
                            let map = ebpf.map("PID_START_TICK").context("PID_START_TICK map")?;
                            freeze_map("PID_START_TICK", map)?;
                        }
                    }
                    SessionPreparation::SelectScope => {
                        uprobe_scope = if let Some(pin) = selected {
                            UProbeScope::OneProcess(
                                NonZeroU32::new(pin.pid())
                                    .context("selected pid must be nonzero")?,
                            )
                        } else {
                            match scope {
                                Scope::Pid(pid) => UProbeScope::OneProcess(
                                    std::num::NonZeroU32::new(*pid)
                                        .context("pid must be non-zero")?,
                                ),
                                // Cgroup and system scoping are enforced in BPF, so the
                                // probe itself is process-wide and the CONFIG bit decides.
                                Scope::Cgroup { .. } | Scope::System => UProbeScope::AllProcesses,
                            }
                        };
                    }
                    SessionPreparation::LoadProgram(prog_name) => {
                        if matches!(prog_name, "sched_process_exec" | "sched_process_exit") {
                            let prog: &mut RawTracePoint = ebpf
                                .program_mut(prog_name)
                                .with_context(|| {
                                    format!("program {prog_name} missing from object")
                                })?
                                .try_into()?;
                            prog.load()
                                .with_context(|| format!("loading required raw {prog_name}"))?;
                        } else if prog_name == "task_newtask" {
                            let prog: &mut BtfTracePoint = ebpf
                                .program_mut(prog_name)
                                .context("program task_newtask missing from object")?
                                .try_into()?;
                            prog.load("task_newtask", host.btf())
                                .context("loading required typed task_newtask")?;
                        } else {
                            let prog: &mut UProbe = ebpf
                                .program_mut(prog_name)
                                .with_context(|| {
                                    format!("program {prog_name} missing from object")
                                })?
                                .try_into()?;
                            if loads_with_multi_flag(backend, prog_name, dynamic_multi) {
                                prog.load_multi().with_context(|| {
                                    format!("loading {prog_name} for multi attach")
                                })?;
                            } else {
                                prog.load()
                                    .with_context(|| format!("loading {prog_name}"))?;
                            }
                        }
                    }
                    SessionPreparation::LoadImagePrograms => {
                        if selected.is_some() {
                            selected_detailed::load_bootstrap(&mut ebpf, host.btf())?;
                        }
                        let query_refusal = match domain {
                            Some(domain) => {
                                match image_query::ImageQueryOwner::load(
                                    &mut ebpf,
                                    host.btf(),
                                    domain,
                                    host.supports_pidfd_iter_selector(),
                                ) {
                                    Ok(owner) => {
                                        image_query = Some(owner);
                                        None
                                    }
                                    Err(error) => Some(format!("{error:#}")),
                                }
                            }
                            None => None,
                        };
                        prepared_instance = Some(InstanceTracking::prepare(
                            &mut ebpf,
                            host.btf(),
                            policy,
                            query_refusal,
                        ));
                    }
                    SessionPreparation::LoadCounterPrograms => {
                        counter
                            .as_ref()
                            .context("counter preparation requires its selected profile")?
                            .validate_and_load(&mut ebpf, backend)?;
                    }
                    SessionPreparation::FreezeDeferred(name) => {
                        freeze_map(name, ebpf.map(name).with_context(|| format!("{name} map"))?)
                            .with_context(|| format!("freezing {name}"))?;
                    }
                    SessionPreparation::PublishTailCalls => {
                        publish_and_freeze_tail_calls(&mut ebpf, unsafe_enabled)
                            .context("publishing and freezing tail calls")?;
                    }
                    SessionPreparation::PrepareEventsDomain => {
                        let events_domain = events::EventsDomain::from_events(&ebpf)?;
                        let discovery_domain = events::DiscoveryDomain::from_discovery(&ebpf)?;
                        root_seed = owned_child.map(|child| RootSeed {
                            pin: child.seed_pin(),
                            domain: events_domain.clone(),
                        });
                        prepared_domain = Some(events_domain);
                        prepared_discovery_domain = Some(discovery_domain);
                    }
                }
                Ok(())
            });
        // No producer attached yet; a selected attempt takes custody first.
        preparation?;
        let events_domain = prepared_domain.expect("preparation established the events domain");
        let discovery_domain =
            prepared_discovery_domain.expect("preparation established the discovery domain");
        let image_coverage = image_query::CoverageControl::new(&ebpf)?;
        let pause_cell = PauseCell::take(&mut ebpf, pause_key)?;

        let pid_lifecycle = pid_lifecycle_tap_for(
            uprobe_scope,
            owned_child.and_then(|child| NonZeroU32::new(child.pid())),
            &discovery_domain,
        );

        Ok((
            Self {
                return_probe_admission: None,
                stop_gate: stop_gate.expect("preparation established the stop gate"),
                native_selection,
                image_coverage,
                image_query,
                ebpf,
                events_domain,
                events_consumer: None,
                discovery_domain,
                trace_coverage: None,
                trace_proof: None,
                discovery_consumer: None,
                discovery_staged: DiscoveryStage::default(),
                root_seed,
                attach_failures: vec![],
                slot_object_failures: 0,
                attach_exhausted: BTreeSet::new(),
                detach_failures: vec![],
                detach_quarantine: BTreeSet::new(),
                quarantine_reasons: BTreeMap::new(),
                producers_detached: false,
                detach_wall_ms: 0,
                attach_mono_ns: None,
                slot_attached_at: BTreeMap::new(),
                key_first_attach: BTreeMap::new(),
                counter_collection_generation,
                successful_static: BTreeSet::new(),
                dynamic_attach_evidence: DynamicAttachEvidence::default(),
                policy,
                embedded_flavor: flavor,
                backend,
                selection: BackendSelection::Auto,
                backend_fallback: None,
                dynamic_multi,
                unpublished_mechanisms,
                uprobe_scope,
                pause_cell,
                lifecycle_tracking_unavailable: None,
                process_creation_tracking_unavailable: None,
                retained_static: BTreeMap::new(),
                count_only_disputed: BTreeSet::new(),
                count_only_armed,
                pid_pairs: pid_continuity::PairBook::default(),
                global_retirements: global_retirement::Retirements::default(),
                native_retirement: native_retirement::NativeRetirement::default(),
                deferred_group_slots: BTreeSet::new(),
                submitted_terminal_slots: BTreeSet::new(),
                pid_health: pid_continuity::OwnerHealth::default(),
                prepared_owner_limit: prepared_owner_limit
                    .expect("identity preparation retained exact owner limit"),
                pid_lifecycle,
                links: RevisedLinks::new(),
                instance: InstanceTracking::default(),
                cleanup_worker: Some(CleanupWorker::pre_start()),
                producer_detach: OwnedProducerDetach::NotStarted,
                native_completion_mint: NativeCompletionMint::default(),
                object_decode: None,
                #[cfg(feature = "h6-reexec-diagnostic")]
                reexec_diagnostic: None,
                last_counter_stage_check: None,
                journal,
                key_sizes,
                sealed_journal_linked: None,
                counter_banks: counter
                    .map(|prepared| prepared.banks.with_detail_child_ring_bytes(ring_bytes)),
            },
            prepared_instance.expect("preparation established image program load result"),
        ))
    }
}
