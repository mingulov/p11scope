
#[derive(Default)]
pub(crate) struct ScriptedSession {
    #[cfg(feature = "h6-reexec-diagnostic")]
    pub(crate) reexec_diagnostic: Option<crate::attach::reexec_diagnostic::Diagnostic>,
    #[cfg(feature = "h6-reexec-diagnostic")]
    pub(crate) diagnostic_at_preflight: Cell<Option<crate::attach::reexec_diagnostic::Record>>,
    pub(crate) capture_policy: Option<CapturePolicy>,
    pub(crate) probes_process_wide: bool,
    pub(crate) pid_continuity: Option<RefCell<crate::attach::PidSessionFixture>>,
    pub(crate) global_retirement: Option<RefCell<crate::attach::RetirementFixture>>,
    /// T4b seam: fail every `prepare_collected_static_retirement` call
    /// (the G9 trigger for pre/post-take prepare errors).
    pub(crate) fail_collected_prepare: Cell<bool>,
    /// Test seam: fail every `begin_collected_static_retirement` call
    /// (the trigger for a begin error before native mutation).
    pub(crate) fail_collected_begin: Cell<bool>,
    /// T4b seam: report a logical retirement leaf (the G24 Singles
    /// twin takes no native path).
    pub(crate) logical_retirement: Cell<bool>,
    /// 6.14 Option A seam: the instance-continuity hooks are live
    /// for this scripted capture. Default false (refused), matching
    /// the trait's fail-closed default; a test proving `mapped` sets
    /// it explicitly, never by relying on the default.
    pub(crate) instance_hooks_live: Cell<bool>,
    pub(crate) dequeues: VecDeque<Result<Option<crate::events::DiscoveryItem>>>,
    /// The staged FIFO, mirroring production: `stage_discovery` moves
    /// scripted ring outcomes here, `discovery_dequeue` serves it
    /// first, and staged items hold shared-allowance credits.
    staged: VecDeque<crate::events::DiscoveryItem>,
    /// Items taken off the scripted ring, staged ones included.
    pub(crate) consumed: u64,
    /// `consumed` at the last empty read: a scripted `None` is always a
    /// truly empty ring. Tests overwrite it to pose a refusal.
    pub(crate) drained_at: Option<u64>,
    /// Poses a session that never read its ring.
    pub(crate) discovery_consumer_absent: bool,
    /// Scripted pre-arm link facts (packet 6.13 residual tests): live
    /// slot links plus their attach-complete stamps. Empty unless a test
    /// sets them; production `Session` supplies the real ones.
    pub(crate) scripted_links: BTreeSet<u32>,
    /// The kernel has not let go of detached function hooks yet.
    pub(crate) detached_hooks_linger: bool,
    pub(crate) scripted_stamps: BTreeMap<u32, u64>,
    /// When what was there at the start had its hooks.
    pub(crate) scripted_beginning: Option<u64>,
    /// When set, every slot an `attach_targets` call attaches gets this
    /// attach-complete stamp (first stamp wins) and a live link, like
    /// the real session's per-slot completion. Unset, attaches leave
    /// neither.
    pub(crate) stamp_attached_slots: Option<u64>,
    /// Scripted revival probe: retired slots reported physically
    /// detached, and detached slots reported counts-final. Empty
    /// unless a test sets them (fail-closed like the trait).
    pub(crate) scripted_revival_detached: BTreeSet<u32>,
    pub(crate) scripted_revival_finalized: BTreeSet<u32>,
    pub(crate) counters: CounterSnapshot,
    /// One entry per upcoming `counter_snapshot` call; `true` fails it.
    counter_script: RefCell<VecDeque<bool>>,
    counter_reads: Cell<u64>,
    pub(crate) detach_exports: Vec<DynamicExportIdentity>,
    pub(crate) detach_failed: bool,
    /// The kernel refuses every hook in a dynamic loader.
    pub(crate) refuse_dynamic_loader: bool,
    detach_failures: Vec<String>,
    pub(crate) detached: Vec<LoaderContextId>,
    /// A program that ends while the next dynamic detach runs.
    pub(crate) ends_during_detach: Option<std::process::Child>,
    /// Slot counts of every `detach_slots` call, in order.
    pub(crate) detached_slots: Vec<usize>,
    /// Exact slot identities of every `detach_slots` call, in order.
    pub(crate) detached_slot_indices: Vec<Vec<u32>>,
    /// Exact targets requested through failed-attachment/selection cleanup,
    /// distinct from retirement of accepted coverage.
    pub(crate) failed_cleanup_slot_indices: Vec<Vec<u32>>,
    /// Exact slot identities of every `replace_targets` call, in order.
    pub(crate) replaced_slot_indices: Vec<Vec<u32>>,
    /// Slot indices skipped as ended-watch targets by `attach_targets`
    /// (packet 6.13, R2-D1-7), in call order.
    pub(crate) skipped_ended: Vec<u32>,
    /// One entry per upcoming `detach_slots` call; `true` fails it.
    detach_slot_script: VecDeque<bool>,
    /// One entry per upcoming `detach_slots` call; `true` fails it
    /// before any link mutation, recording no detach failure (a program
    /// fd that cannot be resolved for a group rebuild).
    detach_slot_premutation_script: VecDeque<bool>,
    /// One entry per upcoming `replace_targets` call; `true` fails the
    /// replacement's cleanup detach (all targets fail, the failure is
    /// recorded, `failed_detach` returns set). Later calls succeed.
    replacement_detach_script: VecDeque<bool>,
    /// One entry per upcoming `replace_targets` call; `true` fails the
    /// whole replacement after recording a detach failure. Later calls
    /// succeed.
    replacement_error_script: VecDeque<bool>,
    /// One rebuild report per upcoming `detach_slots` call; later calls
    /// report no rebuild.
    detach_rebuild_script: VecDeque<DetachOutcome>,
    /// Static target slot indices that the next attach reports as failed.
    fail_target_slots: BTreeSet<u32>,
    /// Failed slots the next attach reports as exhaustion-unfinished
    /// (fix6 A3): the engine withholds exactly these for retry.
    exhaust_target_slots: BTreeSet<u32>,
    /// Slot counts of every `attach_targets` call, in order.
    pub(crate) attached_slots: Vec<usize>,
    /// Every attach request's exact `(slot, object, file offset)`
    /// targets in submission order, so a twin can tell a correct plan
    /// from a wrong submitted target.
    pub(crate) attached_requests: Vec<Vec<(u32, PinnedObjectId, u64)>>,
    /// Counter growth staging calls, as plan slot counts at call time.
    pub(crate) staged_counter_calls: Vec<usize>,
    /// Scripted counter staging outcomes, replayed in order.
    pub(crate) counter_stage_script: VecDeque<BankPublication>,
    /// Scripted last staging check name, reported for scripted
    /// `Topology` refusals so tests can pin the refusal text.
    pub(crate) scripted_last_check: Option<&'static str>,
    /// Dynamic exports requested by the Engine, in order.
    pub(crate) dynamic_attach_calls: Vec<DynamicExportIdentity>,
    pub(crate) dynamic_export_links: Vec<(LoaderContextId, PinnedObjectId, u64, u64, HookAbi)>,
    pub(crate) dynamic_attach_reports_added: bool,
    pub(crate) dynamic_loader_attach_calls: usize,
    /// Loader attaches, export attaches and ring stagings, in call order.
    pub(crate) call_order: Vec<&'static str>,
    /// The position of every bounded collection, in call order.
    pub(crate) collected_to: Vec<usize>,
    pub(crate) dynamic_loader_reports_added: bool,
    pub(crate) dynamic_loader_links: Vec<(LoaderContextId, PinnedObjectId, u64, u64)>,
    /// Runs once during the loader-link query, after the engine's first pin check.
    /// Runs before every check of the files that get new hooks.
    pub(crate) before_file_check: RefCell<Option<Box<dyn FnMut()>>>,
    pub(crate) before_dynamic_loader_query: RefCell<Option<Box<dyn FnOnce()>>>,
    /// Runs once before the next loader link is installed. Tests use
    /// actual child I/O here to map a provider after inventory's rescan.
    pub(crate) before_dynamic_loader_attach: Option<Box<dyn FnOnce()>>,
    pub(crate) selection_table_read: Option<(MapEntry, ScannedTable)>,
    /// Killed and reaped from inside `attach_targets`, i.e. exactly between
    /// a generation precheck and its postcheck.
    kill_on_attach: Vec<u32>,
    /// Killed and reaped after one dynamic link mutation, before its
    /// generation postcheck.
    kill_on_dynamic_attach: Option<u32>,
    /// Killed and reaped inside the next `attach_dynamic_loader`, i.e.
    /// between a loader arm's generation precheck and its postcheck.
    kill_on_dynamic_loader_attach: Option<u32>,
    /// Pids whose dynamic export attach fails ordinarily: no link is
    /// recorded and no detach bookkeeping is damaged, so the tick stays
    /// open. Mirrors a fixed-purpose attach error, not a refusal.
    fail_dynamic_attach_pids: BTreeSet<u32>,
    /// Refuses every `preflight_targets`, i.e. a pure preflight refusal.
    refuse_preflight: bool,
    /// When set, `preflight_targets` runs the production identity gate
    /// over the candidate's pins (`preflight_pinned_identity`) before
    /// its scripted refusals. Unset, pins are not judged.
    pub(crate) preflight_checks_pins: bool,
    /// One entry per upcoming `preflight_targets` call; `true` refuses
    /// that call. Later calls follow `refuse_preflight`.
    preflight_refusals: RefCell<VecDeque<bool>>,
    /// One entry per upcoming `preflight_targets` call: `Some(pid)` is
    /// killed and reaped inside that call, i.e. a generation lost after
    /// the candidate was built but before its admission reads the views.
    preflight_losses: RefCell<VecDeque<Option<u32>>>,
    /// One entry per upcoming `detach_slots` call: `Some(pid)` is killed
    /// and reaped inside that call, i.e. a generation lost during the
    /// kernel's serialized link teardown, after the candidate's admission
    /// and before the next generation check.
    detach_losses: VecDeque<Option<u32>>,
    pub(crate) preflight_targets: RefCell<Vec<Vec<(u32, PinnedObjectId, u64)>>>,
    /// How many times the Engine staged DISCOVERY off the ring.
    pub(crate) stage_calls: usize,
    /// The `stage_discovery` calls that fail, counted from one.
    pub(crate) failing_stage_calls: BTreeSet<usize>,
}

/// SIGKILL plus `waitpid`, so the retained generation is provably gone
/// before the caller's postcheck reads it.
fn kill_and_reap(pid: u32) {
    let pid = pid as libc::pid_t;
    assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);
    let mut status = 0;
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
}

impl ScriptedSession {
    fn detach_slots_with_ended(
        &mut self,
        slots: &[plan::Slot],
        ended: Option<(&ProcessView, &crate::attach::EndedPidRetirement)>,
    ) -> Result<DetachOutcome> {
        self.detached_slots.push(slots.len());
        self.detached_slot_indices
            .push(slots.iter().map(|slot| slot.index).collect());
        if let Some(Some(pid)) = self.detach_losses.pop_front() {
            kill_and_reap(pid);
        }
        let untouched_refusal = if slots.is_empty() && self.pid_continuity.is_some() {
            false
        } else {
            self.detach_slot_premutation_script
                .pop_front()
                .unwrap_or(false)
        };
        if untouched_refusal {
            bail!("scripted program fd resolution failed before any link mutation");
        }
        let native_failure = if slots.is_empty() && self.pid_continuity.is_some() {
            false
        } else {
            self.detach_slot_script.pop_front().unwrap_or(false)
        };
        let rebuild = self.pid_continuity.as_mut().map(|continuity| match ended {
            Some((owner, proof)) => continuity
                .borrow_mut()
                .detach_ended_pid_slots(slots, owner, proof),
            None => continuity.borrow_mut().detach(slots),
        });
        if native_failure {
            self.detach_failures
                .push("scripted one-shot slot detach failed".into());
            bail!("scripted one-shot slot detach failed");
        }
        Ok(rebuild.unwrap_or_else(|| self.detach_rebuild_script.pop_front().unwrap_or_default()))
    }

    /// A session whose ring holds exactly these records and whose producer
    /// counters authorize `loader_hits` loader records.
    pub(crate) fn with_records(
        records: impl IntoIterator<Item = DiscoveryRecord>,
        loader_hits: u64,
    ) -> Self {
        Self {
            dequeues: records
                .into_iter()
                .map(|record| Ok(Some(crate::events::DiscoveryItem::Record(record))))
                .collect(),
            counters: CounterSnapshot {
                loader_hits,
                ..CounterSnapshot::default()
            },
            ..Self::default()
        }
    }

    /// Schedules the outcome of the next producer-counter reads; `true`
    /// fails that read. Later reads succeed.
    pub(crate) fn fail_counter_reads(&mut self, script: impl IntoIterator<Item = bool>) {
        *self.counter_script.borrow_mut() = script.into_iter().collect();
    }

    pub(crate) fn counter_reads(&self) -> u64 {
        self.counter_reads.get()
    }

    /// A session whose next `attach_targets` kills and reaps `pid`, i.e.
    /// loses the retained generation exactly between a link mutation's
    /// generation precheck and its postcheck.
    pub(crate) fn losing_generation_at_attach(pid: u32) -> Self {
        Self {
            kill_on_attach: vec![pid],
            ..Self::default()
        }
    }

    /// Schedules a generation loss inside the next `attach_targets`
    /// call: kills and reaps `pid` exactly between that link mutation's
    /// generation precheck and its postcheck.
    pub(crate) fn lose_generation_at_attach(&mut self, pid: u32) {
        self.kill_on_attach.push(pid);
    }

    /// A session whose target preflight refuses every candidate.
    pub(crate) fn refusing_preflight() -> Self {
        Self {
            refuse_preflight: true,
            ..Self::default()
        }
    }

    /// Schedules the outcome of the next `preflight_targets` calls; `true`
    /// refuses that call.
    pub(crate) fn refuse_preflights(&mut self, script: impl IntoIterator<Item = bool>) {
        *self.preflight_refusals.borrow_mut() = script.into_iter().collect();
    }

    /// Schedules generation losses inside the next `preflight_targets`
    /// calls: `Some(pid)` kills and reaps `pid` in that call.
    pub(crate) fn lose_generations_at_preflight(
        &mut self,
        script: impl IntoIterator<Item = Option<u32>>,
    ) {
        *self.preflight_losses.borrow_mut() = script.into_iter().collect();
    }

    /// Schedules the outcome of the next one-shot slot detaches; `true`
    /// fails that call. Later calls succeed.
    pub(crate) fn fail_slot_detaches(&mut self, script: impl IntoIterator<Item = bool>) {
        self.detach_slot_script = script.into_iter().collect();
    }

    /// Schedules `detach_slots` errors raised before any link mutation:
    /// `true` fails that call without recording a detach failure.
    pub(crate) fn fail_slot_detaches_before_mutation(
        &mut self,
        script: impl IntoIterator<Item = bool>,
    ) {
        self.detach_slot_premutation_script = script.into_iter().collect();
    }

    /// Schedules generation losses inside the next `detach_slots` calls:
    /// `Some(pid)` kills and reaps `pid` in that call.
    pub(crate) fn lose_generations_at_detach(
        &mut self,
        script: impl IntoIterator<Item = Option<u32>>,
    ) {
        self.detach_losses = script.into_iter().collect();
    }

    /// Schedules one rebuild report per upcoming `detach_slots` call.
    /// Later calls report no rebuild.
    pub(crate) fn report_slot_rebuilds(&mut self, script: impl IntoIterator<Item = DetachOutcome>) {
        self.detach_rebuild_script = script.into_iter().collect();
    }

    pub(crate) fn fail_target_slots(&mut self, slots: impl IntoIterator<Item = u32>) {
        self.fail_target_slots = slots.into_iter().collect();
    }

    pub(crate) fn exhaust_target_slots(&mut self, slots: impl IntoIterator<Item = u32>) {
        self.exhaust_target_slots = slots.into_iter().collect();
    }

    /// Schedules the outcome of the next replacement cleanup detaches;
    /// `true` fails that call's cleanup (mirroring a production
    /// `ReplacementOutcome` with `failed_detach` set). Later calls
    /// succeed.
    pub(crate) fn fail_replacement_detaches(&mut self, script: impl IntoIterator<Item = bool>) {
        self.replacement_detach_script = script.into_iter().collect();
    }

    /// Schedules whole-replacement failures for the next
    /// `replace_targets` calls; `true` fails that call after recording
    /// a detach failure. Later calls succeed.
    pub(crate) fn fail_replacements(&mut self, script: impl IntoIterator<Item = bool>) {
        self.replacement_error_script = script.into_iter().collect();
    }

    pub(crate) fn lose_generation_at_dynamic_attach(&mut self, pid: u32) {
        self.kill_on_dynamic_attach = Some(pid);
    }

    /// Schedules a generation loss inside the next `attach_dynamic_loader`:
    /// kills and reaps `pid` between the loader arm's generation precheck
    /// and its postcheck.
    pub(crate) fn lose_generation_at_dynamic_loader_attach(&mut self, pid: u32) {
        self.kill_on_dynamic_loader_attach = Some(pid);
    }

    pub(crate) fn fail_dynamic_attach_for(&mut self, pid: u32) {
        self.fail_dynamic_attach_pids.insert(pid);
    }

    pub(crate) fn clear_dynamic_attach_failures(&mut self) {
        self.fail_dynamic_attach_pids.clear();
    }
}
