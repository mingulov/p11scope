//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry/instance_input/journal_unavailable_tests.rs

//! Twin for the scoped negatives index (D3): every query shape the
//! guards, the staged-row gate and the registration drain use must
//! read exactly what the old full scan read — same rows, same
//! Vec-filing order — across merges, decoys and odd-filed rows.
//! The oracle below IS the old scan (filter over `negatives`), so
//! any index/query divergence fails loudly.

use super::*;

/// File one negative through the production path and assert it sticks.
fn file_negative(scene: &mut UnlinkedScene, record: NegativeRecord) -> NegativeRecord {
    scene
        .registry
        .retain_negative(record, None)
        .expect("the negative files")
}

/// The old full scan as an oracle: every filed row matching the
/// query, in Vec order, identified by pointer.
fn scan_oracle(
    scene: &UnlinkedScene,
    domain: NativeDomainId,
    image: ImageIdentity,
    router: Option<InstanceId>,
    module: Option<ModuleId>,
) -> Vec<*const NegativeRecord> {
    scene
        .registry
        .instance_state
        .negatives
        .iter()
        .filter(|negative| {
            // Accessor shape (module unknown): only Domain, Task
            // and Image rows can name the row; every other shape
            // matches routers exactly like the drain.
            if module.is_none()
                && !matches!(
                    negative.kind,
                    NegativeKind::Domain | NegativeKind::Task | NegativeKind::Image
                )
            {
                return false;
            }
            negative.matches_router_opt(domain, image, router, module.unwrap_or(ModuleId(0)))
        })
        .map(|negative| negative as *const NegativeRecord)
        .collect()
}

/// Assert one query shape reads exactly the oracle's rows.
fn assert_query_matches_oracle(
    scene: &UnlinkedScene,
    what: &str,
    domain: NativeDomainId,
    image: ImageIdentity,
    router: Option<InstanceId>,
    module: Option<ModuleId>,
    expect_len: usize,
) {
    let indexed: Vec<*const NegativeRecord> = scene
        .registry
        .negatives_matching(
            domain,
            image.task_cookie,
            image.exec_id,
            router.map(|router| router.get()),
            module,
        )
        .into_iter()
        .map(|negative| negative as *const NegativeRecord)
        .collect();
    let oracle = scan_oracle(scene, domain, image, router, module);
    assert_eq!(
        indexed, oracle,
        "{what}: indexed rows match the scan oracle in Vec order"
    );
    assert_eq!(
        indexed.len(),
        expect_len,
        "{what}: exact hit count pins the scope coverage"
    );
}

#[test]
pub(super) fn negatives_index_matches_scan_oracle() {
    let mut scene = UnlinkedScene::with_limits(64);
    let foreign = NativeDomainId::try_mint().expect("second domain");
    let (key, id) = scene.register(3);
    let module = scene
        .registry
        .instance_state
        .semantics
        .get(&id)
        .expect("registered feed")
        .module;
    let cookie = key.image.task_cookie;
    let exec = key.image.exec_id;
    let router = key.router.get();

    // One row per scope over the key's parts, filed Domain-first
    // so Vec order differs from probe order (the index must sort
    // back to filing order, not probe order).
    let filed = [
        NegativeRecord::domain(scene.domain),
        {
            let mut record = NegativeRecord::domain(scene.domain);
            record.kind = NegativeKind::Task;
            record.cookie = cookie;
            record
        },
        {
            let mut record = NegativeRecord::domain(scene.domain);
            record.kind = NegativeKind::Image;
            record.cookie = cookie;
            record.exec = exec;
            record
        },
        {
            let mut record = NegativeRecord::domain(scene.domain);
            record.kind = NegativeKind::Module;
            record.cookie = cookie;
            record.exec = exec;
            record.module = module;
            record
        },
        {
            let mut record = NegativeRecord::domain(scene.domain);
            record.kind = NegativeKind::Exact;
            record.cookie = cookie;
            record.exec = exec;
            record.router = router;
            record.module = module;
            record
        },
    ];
    for record in filed {
        file_negative(&mut scene, record);
    }
    // Decoys: same shapes, foreign parts — never hit.
    for record in [
        NegativeRecord::domain(foreign),
        {
            let mut record = NegativeRecord::domain(scene.domain);
            record.kind = NegativeKind::Task;
            record.cookie = cookie + 1000;
            record
        },
        {
            let mut record = NegativeRecord::domain(scene.domain);
            record.kind = NegativeKind::Exact;
            record.cookie = cookie;
            record.exec = exec;
            record.router = router + 1000;
            record.module = module;
            record
        },
    ] {
        file_negative(&mut scene, record);
    }
    // A same-scope refile merges (barrier max, reasons OR) and
    // holds one row, one position.
    let mut refile = NegativeRecord::domain(scene.domain);
    refile.kind = NegativeKind::Task;
    refile.cookie = cookie;
    refile.barrier = 9;
    refile.reasons = 0b101;
    let merged = file_negative(&mut scene, refile);
    assert_eq!(merged.barrier, 9, "the refile merges its barrier");
    assert_eq!(merged.reasons, 0b101, "the refile merges its reasons");
    assert_eq!(
        scene.registry.instance_state.negatives.len(),
        8,
        "5 scopes + 3 decoys + 0 for the merge"
    );
    // An odd-filed row (tests-only shape): kind Image with a
    // nonzero module files its own row (full-field dedup) but
    // normalizes onto the Image scope for queries.
    let mut odd = NegativeRecord::domain(scene.domain);
    odd.kind = NegativeKind::Image;
    odd.cookie = cookie;
    odd.exec = exec;
    odd.module = ModuleId(module.0 + 500);
    file_negative(&mut scene, odd);
    assert_eq!(
        scene.registry.instance_state.negatives.len(),
        9,
        "the odd row files beside the merged scopes"
    );
    assert_eq!(
        scene.registry.instance_state.neg_by_scope.len(),
        8,
        "8 normalized scopes index 9 rows (the odd row shares Image)"
    );

    // Guard shape: every scope over the key's parts hits (5
    // scopes + the odd Image row); decoys and the merge (one
    // row) stay out.
    assert_query_matches_oracle(
        &scene,
        "guard shape",
        scene.domain,
        key.image,
        Some(key.router),
        Some(module),
        6,
    );
    // Fold-fresh shape (no router): Exact cannot match.
    assert_query_matches_oracle(
        &scene,
        "routerless shape",
        scene.domain,
        key.image,
        None,
        Some(module),
        5,
    );
    // Staged-only shape (no module): Module/Exact cannot match.
    assert_query_matches_oracle(
        &scene,
        "moduleless shape",
        scene.domain,
        key.image,
        Some(key.router),
        None,
        4,
    );
    // A foreign domain hits only its own Domain row.
    assert_query_matches_oracle(
        &scene,
        "foreign domain",
        foreign,
        key.image,
        Some(key.router),
        Some(module),
        1,
    );
    // A foreign cookie hits only the Domain row.
    assert_query_matches_oracle(
        &scene,
        "foreign cookie",
        scene.domain,
        ImageIdentity {
            task_cookie: cookie + 7777,
            exec_id: exec,
        },
        Some(key.router),
        Some(module),
        1,
    );
    // A foreign module drops Module/Exact (3: Domain, Task, Image
    // + the odd Image row).
    assert_query_matches_oracle(
        &scene,
        "foreign module",
        scene.domain,
        key.image,
        Some(key.router),
        Some(ModuleId(module.0 + 1)),
        4,
    );
    // A foreign router drops Exact only.
    assert_query_matches_oracle(
        &scene,
        "foreign router",
        scene.domain,
        key.image,
        Some(InstanceId::from_raw(router + 31337)),
        Some(module),
        5,
    );
}
