
fn budget(n: u64) -> InventoryBudget {
    InventoryBudget::new(n, n * 8).unwrap()
}

/// A book at instant 100 whose PID scope (if any) has no start time.
fn test_book(n: u64, pair_limit: usize, scope_pid: Option<u32>) -> CaptureBook {
    CaptureBook::new(
        budget(n),
        pair_limit,
        scope_pid.map(|pid| ScopeIncarnation {
            pid,
            start_time: None,
        }),
        100,
    )
}

fn regression(book: &mut CaptureBook, health: &CaptureHealth) -> Option<String> {
    assess_health(book, health).regression
}

/// An attach set that absorbed one module per `(name, endpoints)`, each
/// in its own provider file, plus the deltas each absorb produced.
struct SetFixture {
    dir: tempfile::TempDir,
    set: InventoryAttachSet,
    paths: Vec<PathBuf>,
}

impl SetFixture {
    fn new(n: u64) -> Self {
        // The info twins absorb info-named endpoints through this
        // set: opt into info capture like --provider-info does.
        let mut set = InventoryAttachSet::new(budget(n));
        set.set_info_capture(true);
        Self {
            dir: tempfile::tempdir().unwrap(),
            set,
            paths: Vec::new(),
        }
    }

    /// One pass that adds provider `name` with `endpoints` offsets (and
    /// re-presents every earlier provider, as a real pass would).
    fn pass(&mut self, name: &str, endpoints: u64) -> TargetDelta {
        let path = fx::provider(&self.dir, name, &format!("provider-{name}"));
        self.paths.push(path);
        let files: Vec<(&std::path::Path, String)> = self
            .paths
            .iter()
            .map(|path| (path.as_path(), format!("sha-{}", path.display())))
            .collect();
        let borrowed: Vec<(&std::path::Path, &str)> = files
            .iter()
            .map(|(path, sha)| (*path, sha.as_str()))
            .collect();
        let pins = fx::pass_pins(&borrowed);
        let modules: Vec<_> = self
            .paths
            .iter()
            .map(|path| fx::module(&pins, path, &fx::offsets(endpoints)))
            .collect();
        let plan = fx::lower_named(
            &modules,
            &pins,
            AdmissionPolicy::Inventory(self.set.budget()),
        );
        self.set.absorb(&plan, &pins).delta
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Op {
    Publish(u32, u32),
    Attach(u32),
    /// One uprobe-multi link over these endpoint IDs (Multi).
    Group(&'static str, Vec<u32>),
    /// One info return link over this endpoint (Singles).
    Return(u32),
    /// One info kind publication (endpoint, kind).
    PublishInfoKind(u32, u8),
    /// One info kind revocation attempt (endpoint).
    RevokeInfoKind(u32),
    /// One INFO_KIND cell read inside a revocation attempt.
    ReadInfoKindCell(u32),
    /// One INFO_KIND cell write inside a revocation attempt.
    WriteInfoKindCell(u32, u64),
}

#[derive(Default)]
struct Log {
    ops: Vec<Op>,
    live: usize,
    /// The entry program each endpoint ID attached (Singles).
    programs: BTreeMap<u32, &'static str>,
}

struct FakeLink {
    log: Arc<Mutex<Log>>,
}

impl Drop for FakeLink {
    fn drop(&mut self) {
        self.log.lock().unwrap().live -= 1;
    }
}

#[derive(Default)]
struct FakeIo {
    log: Arc<Mutex<Log>>,
    /// attach() fails with no link for these endpoint IDs.
    refuse: BTreeSet<u32>,
    /// attach() hands back a link whose custody check then fails.
    poison: BTreeSet<u32>,
    /// attach() fails with EMFILE (no link) for these endpoint IDs.
    emfile: BTreeSet<u32>,
    /// Info return attaches fail with EMFILE (no link) for these
    /// endpoint IDs; entries are unaffected.
    emfile_returns: BTreeSet<u32>,
    /// Info return attaches fail deterministically (no link, no
    /// EMFILE) for these endpoint IDs; entries are unaffected.
    refuse_returns: BTreeSet<u32>,
    /// Info kind revocations fail for these endpoint IDs (the cell
    /// keeps its kind and the write retries on the next extend).
    fail_revokes: BTreeSet<u32>,
    /// Info kind revocation reads sleep past a tight window for
    /// these endpoint IDs (the lookup crosses the extend deadline).
    slow_revoke_reads: BTreeSet<u32>,
    /// The scripted INFO_KIND cells publications write and
    /// revocations clear (absent reads zero, like the map).
    revoke_cells: BTreeMap<u32, u64>,
    /// attach_entry_group() halts as an unsupported kernel would.
    unsupported: bool,
    /// Leaf links an EMFILE halt creates (as a bisect would, after a
    /// poison split) before halting; the halt closes them.
    leaves_before_halt: usize,
    /// attach_entry_group() takes this long (a slow registration walk).
    group_delay: Duration,
    /// ... plus this long per site (per `slow` site when that is set).
    site_delay: Duration,
    /// Only these endpoint IDs cost `site_delay` (empty: every site).
    slow: BTreeSet<u32>,
}

fn entry_id(cookie: u64) -> u32 {
    cookie as u32
}

impl InventoryLinkIo for FakeIo {
    type Link = (FakeLink, u32);

    fn publish_endpoint(&mut self, endpoint: u32, object: PinnedObjectId) -> Result<()> {
        self.log
            .lock()
            .unwrap()
            .ops
            .push(Op::Publish(endpoint, object.0));
        Ok(())
    }

    fn attach(&mut self, request: InventoryAttachRequest<'_>) -> Result<Self::Link> {
        let (id, program, is_return) = match request {
            InventoryAttachRequest::Entry {
                cookie, program, ..
            } => (entry_id(cookie), Some(program), false),
            InventoryAttachRequest::Return { cookie, .. } => (entry_id(cookie), None, true),
            InventoryAttachRequest::Lifecycle { .. } => (u32::MAX, None, false),
        };
        if self.refuse.contains(&id) {
            bail!("kernel refused entry {id}");
        }
        if self.emfile.contains(&id) {
            return Err(
                anyhow::Error::new(std::io::Error::from_raw_os_error(libc::EMFILE))
                    .context(format!("perf_event_open for entry {id}")),
            );
        }
        if is_return && self.emfile_returns.contains(&id) {
            return Err(
                anyhow::Error::new(std::io::Error::from_raw_os_error(libc::EMFILE))
                    .context(format!("perf_event_open for return {id}")),
            );
        }
        if is_return && self.refuse_returns.contains(&id) {
            bail!("kernel refused return {id}");
        }
        let mut log = self.log.lock().unwrap();
        if is_return {
            log.ops.push(Op::Return(id));
        } else {
            log.ops.push(Op::Attach(id));
        }
        if let Some(program) = program {
            log.programs.insert(id, program);
        }
        log.live += 1;
        Ok((
            FakeLink {
                log: self.log.clone(),
            },
            id,
        ))
    }

    fn publish_info_kind(&mut self, endpoint: u32, kind: u8) -> Result<()> {
        self.log
            .lock()
            .unwrap()
            .ops
            .push(Op::PublishInfoKind(endpoint, kind));
        self.revoke_cells.insert(endpoint, u64::from(kind));
        Ok(())
    }

    fn revoke_info_kind(
        &mut self,
        endpoint: u32,
        resume: super::super::RevokeSubstep,
        deadline: Instant,
        now: &mut dyn FnMut() -> Instant,
    ) -> Result<super::super::RevokeStepOutcome> {
        self.log
            .lock()
            .unwrap()
            .ops
            .push(Op::RevokeInfoKind(endpoint));
        struct Cells<'a> {
            cells: &'a mut BTreeMap<u32, u64>,
            log: std::sync::Arc<std::sync::Mutex<Log>>,
            fail: &'a BTreeSet<u32>,
            slow: &'a BTreeSet<u32>,
        }
        impl super::super::InfoKindIo for Cells<'_> {
            fn read_kind(&mut self, endpoint: u32) -> Result<u64> {
                self.log
                    .lock()
                    .unwrap()
                    .ops
                    .push(Op::ReadInfoKindCell(endpoint));
                if self.slow.contains(&endpoint) {
                    std::thread::sleep(Duration::from_millis(200));
                }
                if self.fail.contains(&endpoint) {
                    bail!("injected info kind revoke fault on {endpoint}");
                }
                Ok(self.cells.get(&endpoint).copied().unwrap_or(0))
            }
            fn write_kind(&mut self, endpoint: u32, value: u64) -> Result<()> {
                self.log
                    .lock()
                    .unwrap()
                    .ops
                    .push(Op::WriteInfoKindCell(endpoint, value));
                if self.fail.contains(&endpoint) {
                    bail!("injected info kind revoke fault on {endpoint}");
                }
                self.cells.insert(endpoint, value);
                Ok(())
            }
        }
        let mut cells = Cells {
            cells: &mut self.revoke_cells,
            log: std::sync::Arc::clone(&self.log),
            fail: &self.fail_revokes,
            slow: &self.slow_revoke_reads,
        };
        super::super::revoke_info_kind_step(&mut cells, endpoint, resume, deadline, now)
    }

    fn detach(&mut self, _link: &mut Self::Link) -> Result<()> {
        Ok(())
    }

    fn attachment_error(&self, link: &Self::Link) -> Option<String> {
        self.poison
            .contains(&link.1)
            .then(|| format!("post-acquisition failure on {}", link.1))
    }

    /// One link per group, the kernel's bisect modelled exactly: refused
    /// sites fail alone and the accepted ones share one link; EMFILE or an
    /// unsupported kernel halt with no link. The link carries the group's
    /// first accepted ID (so `poison` can target a group).
    fn attach_entry_group(
        &mut self,
        request: InventoryGroupRequest<'_>,
    ) -> std::result::Result<
        super::super::activation::InventoryGroupAttach<Self::Link>,
        scopekit_uprobe_multi::BisectHalt,
    > {
        let ids: Vec<u32> = request
            .sites
            .iter()
            .map(|(_, cookie)| entry_id(*cookie))
            .collect();
        let costly = ids
            .iter()
            .filter(|id| self.slow.is_empty() || self.slow.contains(id))
            .count();
        std::thread::sleep(self.group_delay + self.site_delay * costly as u32);
        // Leaves linked before a halt live briefly, then close.
        let halt_leaves = |io: &Self| {
            let leaves: Vec<FakeLink> = (0..io.leaves_before_halt)
                .map(|_| {
                    let mut log = io.log.lock().unwrap();
                    log.ops.push(Op::Group(request.program, ids.clone()));
                    log.live += 1;
                    FakeLink {
                        log: io.log.clone(),
                    }
                })
                .collect();
            leaves.len()
        };
        if self.unsupported {
            let closed_leaves = halt_leaves(self);
            return Err(scopekit_uprobe_multi::BisectHalt {
                halt: scopekit_uprobe_multi::GroupHalt::Unsupported(
                    std::io::Error::from_raw_os_error(libc::EOPNOTSUPP),
                ),
                closed_leaves,
            });
        }
        if ids.iter().any(|id| self.emfile.contains(id)) {
            let closed_leaves = halt_leaves(self);
            return Err(scopekit_uprobe_multi::BisectHalt {
                halt: scopekit_uprobe_multi::GroupHalt::Exhausted(
                    std::io::Error::from_raw_os_error(libc::EMFILE),
                ),
                closed_leaves,
            });
        }
        let refused: Vec<(usize, std::io::Error)> = ids
            .iter()
            .enumerate()
            .filter(|(_, id)| self.refuse.contains(id))
            .map(|(index, _)| (index, std::io::Error::from_raw_os_error(libc::EINVAL)))
            .collect();
        let accepted: Vec<u32> = ids
            .iter()
            .copied()
            .filter(|id| !self.refuse.contains(id))
            .collect();
        let mut links = Vec::new();
        if let Some(first) = accepted.first().copied() {
            let mut log = self.log.lock().unwrap();
            log.ops.push(Op::Group(request.program, accepted));
            log.live += 1;
            links.push((
                FakeLink {
                    log: self.log.clone(),
                },
                first,
            ));
        }
        Ok(super::super::activation::InventoryGroupAttach { links, refused })
    }

    /// Info return groups mirror entry groups; EMFILE is driven by
    /// `emfile_returns`, and deterministic per-site refusals by
    /// `refuse` or `refuse_returns`, so entries and returns fail
    /// independently.
    fn attach_return_group(
        &mut self,
        request: InventoryGroupRequest<'_>,
    ) -> std::result::Result<
        super::super::activation::InventoryGroupAttach<Self::Link>,
        scopekit_uprobe_multi::BisectHalt,
    > {
        let ids: Vec<u32> = request
            .sites
            .iter()
            .map(|(_, cookie)| entry_id(*cookie))
            .collect();
        if self.unsupported {
            return Err(scopekit_uprobe_multi::BisectHalt {
                halt: scopekit_uprobe_multi::GroupHalt::Unsupported(
                    std::io::Error::from_raw_os_error(libc::EOPNOTSUPP),
                ),
                closed_leaves: 0,
            });
        }
        if ids.iter().any(|id| self.emfile_returns.contains(id)) {
            return Err(scopekit_uprobe_multi::BisectHalt {
                halt: scopekit_uprobe_multi::GroupHalt::Exhausted(
                    std::io::Error::from_raw_os_error(libc::EMFILE),
                ),
                closed_leaves: 0,
            });
        }
        let refused_site = |id: &u32| self.refuse.contains(id) || self.refuse_returns.contains(id);
        let refused: Vec<(usize, std::io::Error)> = ids
            .iter()
            .enumerate()
            .filter(|(_, id)| refused_site(id))
            .map(|(index, _)| (index, std::io::Error::from_raw_os_error(libc::EINVAL)))
            .collect();
        let accepted: Vec<u32> = ids.iter().copied().filter(|id| !refused_site(id)).collect();
        let mut links = Vec::new();
        if let Some(first) = accepted.first().copied() {
            let mut log = self.log.lock().unwrap();
            log.ops.push(Op::Group(request.program, accepted));
            log.live += 1;
            links.push((
                FakeLink {
                    log: self.log.clone(),
                },
                first,
            ));
        }
        Ok(super::super::activation::InventoryGroupAttach { links, refused })
    }
}

struct Harness {
    io: FakeIo,
    targets: InventoryTargets,
    links: Vec<InventoryLinked<(FakeLink, u32)>>,
    book: CaptureBook,
    clock: u64,
}

impl Harness {
    fn new(n: u64, scope_pid: Option<u32>) -> Self {
        Self {
            io: FakeIo::default(),
            targets: InventoryTargets::for_capture(budget(n)),
            links: Vec::new(),
            book: test_book(n, 16, scope_pid),
            clock: 1_000,
        }
    }

    /// A Multi capture's harness: entries attach as groups.
    fn multi(n: u64, scope_pid: Option<u32>) -> Self {
        let mut harness = Self::new(n, scope_pid);
        harness.book.backend = AttachBackend::Multi;
        harness
    }

    /// The groups the IO created, in order: (program, member IDs).
    fn group_ops(&self) -> Vec<(&'static str, Vec<u32>)> {
        self.ops()
            .into_iter()
            .filter_map(|op| match op {
                Op::Group(program, ids) => Some((program, ids)),
                _ => None,
            })
            .collect()
    }

    /// The capture-wide group invariants: every endpoint is a member of at
    /// most one group, every member is attached, every group's links are
    /// still in custody under that group's identity, and no Singles link
    /// exists beside groups.
    fn assert_group_invariants(&self) {
        let mut seen = BTreeSet::new();
        for group in &self.book.groups {
            for member in &group.members {
                assert!(
                    seen.insert(member.0),
                    "endpoint {} is a member of two groups: {:?}",
                    member.0,
                    self.book.groups
                );
            }
            let held = self
                .links
                .iter()
                .filter(|link| {
                    link.target
                        == super::super::activation::InventoryLinkIdentity::EntryGroup(group.serial)
                })
                .count();
            assert_eq!(held, group.links, "group {} link custody", group.serial);
        }
        assert!(
            self.links.iter().all(|link| !matches!(
                link.target,
                super::super::activation::InventoryLinkIdentity::Entry(_)
            )),
            "a Singles link beside groups"
        );
        assert!(
            self.book.attached.iter().all(|id| seen.contains(id)),
            "an attached endpoint outside every group"
        );
    }

    fn extend_with_custody(
        &mut self,
        delta: TargetDelta,
        source: &dyn CaptureTargets,
        window: ExtendWindow,
        custody: &mut dyn FnMut() -> std::result::Result<(), String>,
    ) -> ExtendReceipt {
        let mut receipt = ExtendReceipt::default();
        let clock = &mut self.clock;
        let mut now = || {
            *clock += 10;
            *clock
        };
        extend_entries_with(
            &mut self.io,
            &mut self.targets,
            &mut self.links,
            &mut self.book,
            delta,
            source,
            window,
            custody,
            &mut now,
            &mut receipt,
        );
        receipt
    }

    fn extend(&mut self, delta: TargetDelta, source: &dyn CaptureTargets) -> ExtendReceipt {
        self.extend_with_custody(delta, source, wide(), &mut || Ok(()))
    }

    fn ops(&self) -> Vec<Op> {
        self.io.log.lock().unwrap().ops.clone()
    }

    fn attached_ops(&self) -> Vec<u32> {
        self.ops()
            .into_iter()
            .filter_map(|op| match op {
                Op::Attach(id) => Some(id),
                Op::Publish(..)
                | Op::Group(..)
                | Op::Return(_)
                | Op::PublishInfoKind(..)
                | Op::RevokeInfoKind(_)
                | Op::ReadInfoKindCell(_)
                | Op::WriteInfoKindCell(..) => None,
            })
            .collect()
    }
}

fn wide() -> ExtendWindow {
    ExtendWindow::new(1024, Instant::now() + Duration::from_secs(30)).unwrap()
}

fn ids(endpoints: &[AttachedEndpoint]) -> Vec<u32> {
    endpoints.iter().map(|endpoint| endpoint.id.0).collect()
}

fn delta_ids(delta: &TargetDelta) -> Vec<u32> {
    delta
        .endpoints
        .iter()
        .map(|endpoint| endpoint.id.0)
        .collect()
}

#[test]
fn extend_after_activation_attaches_only_new_ids_and_publishes_each_before_its_link() {
    let mut fixture = SetFixture::new(64);
    let first = fixture.pass("a.so", 3);
    let mut harness = Harness::new(64, None);
    let receipt = harness.extend(first.clone(), &fixture.set);
    assert_eq!(ids(&receipt.attached), [0, 1, 2]);
    assert!(receipt.failed.is_empty() && receipt.known.is_empty());
    assert!(receipt.deferred.endpoints.is_empty());

    let second = fixture.pass("b.so", 2);
    assert_eq!(delta_ids(&second), [3, 4], "the set appends only B");
    let receipt = harness.extend(second.clone(), &fixture.set);
    assert_eq!(ids(&receipt.attached), [3, 4]);

    // A resubmitted (overlapping) delta attaches nothing again.
    let mut both = first;
    both.append(second);
    let receipt = harness.extend(both, &fixture.set);
    assert!(receipt.attached.is_empty() && receipt.failed.is_empty());
    assert_eq!(
        receipt.known.iter().map(|id| id.0).collect::<Vec<_>>(),
        [0, 1, 2, 3, 4]
    );
    assert_eq!(
        harness.attached_ops(),
        [0, 1, 2, 3, 4],
        "each ID attached once"
    );
    // Publish strictly precedes its own attach, with the attach-set object.
    let ops = harness.ops();
    for id in 0..5u32 {
        let publish = ops
            .iter()
            .position(|op| matches!(op, Op::Publish(endpoint, _) if *endpoint == id))
            .unwrap();
        let attach = ops.iter().position(|op| *op == Op::Attach(id)).unwrap();
        assert!(
            publish < attach,
            "endpoint {id} attached before publication"
        );
    }
    assert!(ops.contains(&Op::Publish(0, 0)) && ops.contains(&Op::Publish(3, 1)));
    assert_eq!(harness.links.len(), 5);
    // Attach instants rise with the clock, after each entry's checks.
    assert!(harness.book.attached.len() == 5 && harness.book.failed.is_empty());
}

#[test]
fn a_mid_extend_failure_keeps_link_custody_and_other_endpoints_active() {
    let mut fixture = SetFixture::new(64);
    let delta = fixture.pass("a.so", 5);
    let mut harness = Harness::new(64, None);
    harness.io.refuse.insert(1);
    harness.io.poison.insert(3);
    let receipt = harness.extend(delta, &fixture.set);
    assert_eq!(ids(&receipt.attached), [0, 2, 4]);
    let failed: Vec<(u32, bool)> = receipt
        .failed
        .iter()
        .map(|failure| (failure.id.0, failure.link_retained))
        .collect();
    assert_eq!(failed, [(1, false), (3, true)]);
    assert!(receipt.failed[0].reason.contains("kernel refused entry 1"));
    assert!(
        receipt.failed[1]
            .reason
            .contains("post-acquisition failure on 3")
    );
    // Entry 3's link is still owned; nothing was closed behind the receipt.
    assert_eq!(harness.links.len(), 4);
    assert_eq!(harness.io.log.lock().unwrap().live, 4);
    assert!(
        harness
            .links
            .iter()
            .any(|link| link.target == super::super::activation::InventoryLinkIdentity::Entry(3))
    );
    // A failed ID is never retried, even when resubmitted.
    harness.io.refuse.clear();
    harness.io.poison.clear();
    let again = harness.extend(
        TargetDelta {
            endpoints: fixture.set.endpoints().copied().collect(),
            objects: vec![],
            info_revoked: vec![],
        },
        &fixture.set,
    );
    assert!(again.attached.is_empty());
    assert_eq!(again.known.len(), 5);
}

#[test]
fn an_extend_with_a_changed_pin_refuses_that_object_before_publication() {
    let mut fixture = SetFixture::new(64);
    let a = fixture.pass("a.so", 2);
    let b = fixture.pass("b.so", 2);
    let mut harness = Harness::new(64, None);
    // Rewrite a.so in place after the set retained it.
    use std::io::Write as _;
    std::fs::OpenOptions::new()
        .append(true)
        .open(&fixture.paths[0])
        .unwrap()
        .write_all(b"changed")
        .unwrap();
    let mut both = a;
    both.append(b);
    let receipt = harness.extend(both, &fixture.set);
    assert_eq!(ids(&receipt.attached), [2, 3], "b.so stays extendable");
    assert_eq!(
        receipt.failed.iter().map(|f| f.id.0).collect::<Vec<_>>(),
        [0, 1]
    );
    assert!(
        receipt
            .failed
            .iter()
            .all(|failure| failure.reason.contains("changed") && !failure.link_retained),
        "{:?}",
        receipt.failed
    );
    assert!(
        !harness
            .ops()
            .iter()
            .any(|op| matches!(op, Op::Publish(0 | 1, _) | Op::Attach(0 | 1))),
        "a changed object was published or attached"
    );
}

#[test]
fn an_id_outside_the_prepared_capacity_or_an_abi_mismatch_never_publishes() {
    let mut fixture = SetFixture::new(64);
    let delta = fixture.pass("a.so", 3);
    // The capture was prepared with N = 2: endpoint 2 is out of range.
    let mut harness = Harness::new(2, None);
    let mut bad = delta.clone();
    bad.endpoints[1].abi = p11scope_manifest::elf::ElfAbi::Ilp32;
    let receipt = harness.extend(bad, &fixture.set);
    assert_eq!(ids(&receipt.attached), [0]);
    let reasons: Vec<&str> = receipt.failed.iter().map(|f| f.reason.as_str()).collect();
    assert!(reasons[0].contains("ABI"), "{reasons:?}");
    assert!(reasons[1].contains("exceeds N"), "{reasons:?}");
    assert_eq!(harness.attached_ops(), [0]);
}

#[test]
fn a_spent_window_defers_the_rest_and_a_later_extend_finishes_it() {
    let mut fixture = SetFixture::new(64);
    let delta = fixture.pass("a.so", 5);
    let mut harness = Harness::new(64, None);
    let receipt = harness.extend_with_custody(
        delta,
        &fixture.set,
        ExtendWindow::new(2, Instant::now() + Duration::from_secs(30)).unwrap(),
        &mut || Ok(()),
    );
    assert_eq!(ids(&receipt.attached), [0, 1]);
    assert_eq!(delta_ids(&receipt.deferred), [2, 3, 4]);
    let expired = harness.extend_with_custody(
        receipt.deferred,
        &fixture.set,
        ExtendWindow::new(8, Instant::now()).unwrap(),
        &mut || Ok(()),
    );
    assert!(expired.attached.is_empty());
    assert_eq!(delta_ids(&expired.deferred), [2, 3, 4]);
    let rest = harness.extend(expired.deferred, &fixture.set);
    assert_eq!(ids(&rest.attached), [2, 3, 4]);
}

#[test]
fn custody_lost_after_an_attach_fails_that_entry_with_its_link_and_defers_the_rest() {
    let mut fixture = SetFixture::new(64);
    let delta = fixture.pass("a.so", 4);
    let mut harness = Harness::new(64, Some(4242));
    let mut checks = 0;
    let receipt = harness.extend_with_custody(delta, &fixture.set, wide(), &mut || {
        checks += 1;
        if checks == 2 {
            Err("original exited".into())
        } else {
            Ok(())
        }
    });
    assert_eq!(ids(&receipt.attached), [0]);
    assert_eq!(receipt.failed.len(), 1);
    assert_eq!(receipt.failed[0].id.0, 1);
    assert!(
        receipt.failed[0].link_retained,
        "the suspect link stays owned"
    );
    assert!(receipt.failed[0].reason.contains("PID custody lost"));
    assert_eq!(delta_ids(&receipt.deferred), [2, 3]);
    assert!(matches!(
        harness.book.custody(),
        ScopeCustody::PidLost { .. }
    ));
    assert_eq!(harness.links.len(), 2);
}

#[test]
fn zero_windows_refuse() {
    assert!(ReadWindow::new(0, Instant::now()).is_err());
    assert!(ExtendWindow::new(0, Instant::now()).is_err());
    assert!(ReadWindow::new(1, Instant::now()).is_ok());
}

#[test]
fn pid_scope_without_a_live_original_pidfd_refuses_before_anything_loads() {
    // A start-time fallback pin is never PID-scope custody.
    let error = InventoryCapture::prepare_for_proof(
        CaptureScope::Pid(PidPin::test_proc_only(std::process::id())),
        budget(4),
        caller_budget(budget(4), 2).unwrap(),
        AttachBackend::Singles,
        false,
    )
    .err()
    .expect("a start-time pin was accepted");
    assert!(format!("{error:#}").contains("original pidfd"), "{error:#}");

    // An exited original refuses, whatever now holds its PID.
    let mut child = std::process::Command::new("true").spawn().unwrap();
    let pin = PidPin::open(child.id()).unwrap();
    child.wait().unwrap();
    let error = InventoryCapture::prepare_for_proof(
        CaptureScope::Pid(pin),
        budget(4),
        caller_budget(budget(4), 2).unwrap(),
        AttachBackend::Singles,
        false,
    )
    .err()
    .expect("an exited PID target was accepted");
    assert!(format!("{error:#}").contains("exited"), "{error:#}");

    // C5.11: the facade admits Multi; an unprivileged run fails only at
    // the object load, never at a backend refusal.
    if let Err(error) = InventoryCapture::prepare_for_proof(
        CaptureScope::System,
        budget(4),
        caller_budget(budget(4), 2).unwrap(),
        AttachBackend::Multi,
        false,
    ) {
        assert!(!format!("{error:#}").contains("Singles"), "{error:#}");
    }
}

#[test]
fn low_level_capture_cannot_bypass_live_host_admission() {
    use crate::attach::{MultiHostRefusal, MultiHostStage};
    for backend in [AttachBackend::Multi, AttachBackend::Singles] {
        for errno in [libc::EOPNOTSUPP, libc::EPERM, libc::EINVAL] {
            let refusal = MultiHostRefusal::for_test(MultiHostStage::SelfLink, Some(errno));
            let error = InventoryCapture::prepare_with_host(
                CaptureScope::System,
                budget(1),
                caller_budget(budget(1), 1).unwrap(),
                backend,
                false,
                Err(refusal),
            )
            .err()
            .expect("low-level live constructor must refuse before object preparation");
            assert_eq!(
                error.downcast_ref::<MultiHostRefusal>(),
                Some(&refusal),
                "{error:#}"
            );
        }
    }
}

#[test]
fn capture_activation_admits_pid_only_with_matching_live_custody() {
    let targets = InventoryTargets::for_capture(budget(4));
    let me = PidPin::open(std::process::id()).unwrap();
    super::super::activation::validate_capture_activation(
        &Scope::Pid(std::process::id()),
        Some(&me),
        AttachBackend::Singles,
        budget(4),
        &targets,
    )
    .unwrap();
    for (scope, pin, expected) in [
        (Scope::Pid(std::process::id()), None, "custody"),
        (Scope::Pid(std::process::id() + 1), Some(&me), "instead of"),
        (
            Scope::Pid(std::process::id()),
            Some(&PidPin::test_proc_only(std::process::id())),
            "original pidfd",
        ),
    ] {
        let error = super::super::activation::validate_capture_activation(
            &scope,
            pin,
            AttachBackend::Singles,
            budget(4),
            &targets,
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains(expected), "{error:#}");
    }
    // C5.11: the capture path admits Multi (its entries attach as groups).
    super::super::activation::validate_capture_activation(
        &Scope::System,
        None,
        AttachBackend::Multi,
        budget(4),
        &targets,
    )
    .unwrap();
}
