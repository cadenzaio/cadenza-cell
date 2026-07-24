use std::collections::BTreeSet;

use cadenza_cell::{
    convergence_projection_digest, source_basis_digest, CellConvergenceEngine,
    CellConvergenceProjection, CellGenerationLifecycle, ConvergenceAssignment,
    ConvergenceAuthority, ConvergenceCell, ConvergenceEffect, ConvergenceMember,
    ConvergenceRouteGroup, ConvergenceRouteMember, InstalledRouteCatalog,
    LocalGenerationObservation, LocalMemberInventory, LocalMemberState,
    LocalResidencyObservation, LocalRuntimeInventory, MaterializationAuthority,
    ResidencyStatus, RouteInstallKind, MAXIMUM_LOCAL_MEMBERS, MAXIMUM_ROUTE_GROUPS,
};
use cadenza_chamber::{canonical_sha256, ChamberLane};
use serde_json::json;

const NOW: u64 = 2_000_000_000_000;

fn digest(value: &str) -> String {
    canonical_sha256(&json!(value)).unwrap()
}

fn empty_digest() -> String {
    canonical_sha256(&json!([])).unwrap()
}

fn member(slice_key: &str) -> ConvergenceMember {
    ConvergenceMember {
        slice_key: slice_key.to_owned(),
        member_role: "primary".to_owned(),
        source: json!({
            "object_key": slice_key,
            "version_key": format!("{slice_key}.version.1"),
            "lane": "business",
            "runtime_id": "typescript",
        }),
        materialization: MaterializationAuthority {
            artifact_canonical_base64: "e30=".to_owned(),
            runtime_support: json!({"adapter": "typescript"}),
        },
        residency: None,
    }
}

fn assignment(index: usize, epoch: u64) -> ConvergenceAssignment {
    ConvergenceAssignment {
        replica_key: format!("replica.test.{index:04}"),
        unit_key: format!("unit.test.{index:04}"),
        unit_definition_revision: 1,
        assignment_epoch: epoch,
        slot_cost: 1,
        members: vec![member(&format!("slice.test.{index:04}"))],
    }
}

fn projection(assignments: Vec<ConvergenceAssignment>) -> CellConvergenceProjection {
    let occupied = u64::try_from(assignments.len()).unwrap();
    let mut projection = CellConvergenceProjection {
        contract: "cadenza.cell-convergence-projection".to_owned(),
        version: "0.1.0".to_owned(),
        environment_key: "environment.test.primary".to_owned(),
        evaluated_at_unix_ms: NOW,
        authority_revision: 10,
        reconciliation_input_revision: 5,
        cell: ConvergenceCell {
            cell_key: "cell.test.primary".to_owned(),
            cell_generation_key: "cell-generation.test.primary.0001".to_owned(),
            trust_profile: "trust.standard".to_owned(),
            slot_capacity: 512,
            lifecycle: CellGenerationLifecycle::Ready,
            projection_revision: 3,
            occupied_slot_count: occupied,
            available_slot_count: 512 - occupied,
            generation_expires_at_unix_ms: NOW + 50_000,
        },
        assignments,
        route_catalog: Vec::new(),
        projection_digest: String::new(),
    };
    refresh_digest(&mut projection);
    projection
}

fn refresh_digest(projection: &mut CellConvergenceProjection) {
    projection.projection_digest = convergence_projection_digest(projection).unwrap();
}

fn inventory() -> LocalRuntimeInventory {
    LocalRuntimeInventory {
        environment_key: "environment.test.primary".to_owned(),
        cell_key: "cell.test.primary".to_owned(),
        cell_generation_key: "cell-generation.test.primary.0001".to_owned(),
        last_authority_revision: Some(10),
        generation_observation: None,
        members: Vec::new(),
        installed_routes: None,
    }
}

fn installed_empty() -> InstalledRouteCatalog {
    InstalledRouteCatalog {
        route_epoch: 1,
        membership_digest: empty_digest(),
        exact_digest: empty_digest(),
        routed_members: BTreeSet::new(),
    }
}

fn generation_observation(
    occupied_slot_count: u64,
    route_catalog_digest: String,
) -> LocalGenerationObservation {
    LocalGenerationObservation {
        lifecycle: CellGenerationLifecycle::Ready,
        occupied_slot_count,
        available_slot_count: 512 - occupied_slot_count,
        projection_revision: 3,
        route_catalog_digest,
        expires_at_unix_ms: NOW + 50_000,
    }
}

fn local_member(
    assignment: &ConvergenceAssignment,
    state: LocalMemberState,
) -> LocalMemberInventory {
    let member = &assignment.members[0];
    LocalMemberInventory {
        replica_key: assignment.replica_key.clone(),
        unit_key: assignment.unit_key.clone(),
        unit_definition_revision: assignment.unit_definition_revision,
        assignment_epoch: assignment.assignment_epoch,
        slice_key: member.slice_key.clone(),
        slot_cost: assignment.slot_cost,
        source_basis_digest: source_basis_digest(member).unwrap(),
        state,
        chamber_key: None,
        image_digest: None,
        image_epoch: None,
        activation_grant_key: None,
        projection_acknowledged: false,
        residency: None,
    }
}

fn ready_local(assignment: &ConvergenceAssignment) -> LocalMemberInventory {
    let mut local = local_member(assignment, LocalMemberState::Ready);
    local.chamber_key = Some(format!("chamber.{}", assignment.replica_key));
    local.image_digest = Some(digest(&assignment.replica_key));
    local.image_epoch = Some(assignment.assignment_epoch);
    local.activation_grant_key =
        Some(format!("activation-grant.{}", assignment.replica_key));
    local.projection_acknowledged = true;
    local.residency = Some(LocalResidencyObservation {
        status: ResidencyStatus::Ready,
        expires_at_unix_ms: NOW + 50_000,
    });
    local
}

#[test]
fn empty_cell_generation_is_the_first_bounded_effect() {
    let authority = ConvergenceAuthority::GenerationRequired {
        environment_key: "environment.test.primary".to_owned(),
        cell_key: "cell.test.primary".to_owned(),
        cell_generation_key: "cell-generation.test.primary.0001".to_owned(),
        slot_capacity: 8,
        projection_revision: 7,
    };
    let effect = CellConvergenceEngine
        .decide(&authority, &inventory(), NOW)
        .unwrap();
    assert_eq!(
        effect,
        Some(ConvergenceEffect::PublishGeneration {
            lifecycle: CellGenerationLifecycle::Ready,
            occupied_slot_count: 0,
            available_slot_count: 8,
            projection_revision: 7,
            route_catalog_digest: empty_digest(),
        })
    );
}

#[test]
fn equal_authority_and_local_truth_produce_no_effect() {
    let assignment = assignment(1, 1);
    let projection = projection(vec![assignment.clone()]);
    let mut inventory = inventory();
    inventory.generation_observation = Some(generation_observation(1, empty_digest()));
    inventory.members = vec![ready_local(&assignment)];
    inventory.installed_routes = Some(installed_empty());

    assert_eq!(
        CellConvergenceEngine
            .decide(
                &ConvergenceAuthority::Current(Box::new(projection)),
                &inventory,
                NOW,
            )
            .unwrap(),
        None
    );
}

#[test]
fn materialization_advances_one_explicit_effect_at_a_time() {
    let assignment = assignment(1, 1);
    let projection = projection(vec![assignment.clone()]);
    let authority = ConvergenceAuthority::Current(Box::new(projection));
    let mut inventory = inventory();
    inventory.generation_observation = Some(generation_observation(0, empty_digest()));

    let effect = CellConvergenceEngine
        .decide(&authority, &inventory, NOW)
        .unwrap();
    assert!(
        matches!(
            effect,
            Some(ConvergenceEffect::RequestActivationGrant { .. })
        ),
        "unexpected effect: {effect:?}"
    );

    let mut local = local_member(&assignment, LocalMemberState::GrantPending);
    inventory.members = vec![local.clone()];
    assert!(matches!(
        CellConvergenceEngine
            .decide(&authority, &inventory, NOW)
            .unwrap(),
        Some(ConvergenceEffect::RequestActivationGrant { .. })
    ));

    local.activation_grant_key = Some("activation-grant.test.1".to_owned());
    inventory.members = vec![local.clone()];
    assert!(matches!(
        CellConvergenceEngine
            .decide(&authority, &inventory, NOW)
            .unwrap(),
        Some(ConvergenceEffect::PrepareMember { .. })
    ));

    local.state = LocalMemberState::Materializing;
    local.chamber_key = Some("chamber.test.1".to_owned());
    local.image_digest = Some(digest("image.test.1"));
    local.image_epoch = Some(1);
    inventory.members = vec![local.clone()];
    inventory.generation_observation = Some(generation_observation(1, empty_digest()));
    assert!(matches!(
        CellConvergenceEngine
            .decide(&authority, &inventory, NOW)
            .unwrap(),
        Some(ConvergenceEffect::PublishResidency {
            status: ResidencyStatus::Materializing,
            ..
        })
    ));

    local.residency = Some(LocalResidencyObservation {
        status: ResidencyStatus::Materializing,
        expires_at_unix_ms: NOW + 50_000,
    });
    inventory.members = vec![local.clone()];
    assert!(matches!(
        CellConvergenceEngine
            .decide(&authority, &inventory, NOW)
            .unwrap(),
        Some(ConvergenceEffect::ActivateMember { .. })
    ));

    local.state = LocalMemberState::Ready;
    inventory.members = vec![local.clone()];
    assert!(matches!(
        CellConvergenceEngine
            .decide(&authority, &inventory, NOW)
            .unwrap(),
        Some(ConvergenceEffect::ApplyMemberProjection { .. })
    ));

    local.projection_acknowledged = true;
    inventory.members = vec![local];
    assert!(matches!(
        CellConvergenceEngine
            .decide(&authority, &inventory, NOW)
            .unwrap(),
        Some(ConvergenceEffect::PublishResidency {
            status: ResidencyStatus::Ready,
            ..
        })
    ));
}

#[test]
fn withdrawal_publishes_draining_then_fences_routes_before_process_drain() {
    let authority = ConvergenceAuthority::Current(Box::new(projection(Vec::new())));
    let stale_assignment = assignment(1, 1);
    let stale = ready_local(&stale_assignment);
    let mut inventory = inventory();
    inventory.generation_observation =
        Some(generation_observation(1, digest("old-routes")));
    inventory.members = vec![stale.clone()];
    inventory.installed_routes = Some(InstalledRouteCatalog {
        route_epoch: 4,
        membership_digest: digest("old-membership"),
        exact_digest: digest("old-routes"),
        routed_members: BTreeSet::from([(
            stale.replica_key.clone(),
            stale.assignment_epoch,
            stale.slice_key.clone(),
        )]),
    });

    assert!(matches!(
        CellConvergenceEngine
            .decide(&authority, &inventory, NOW)
            .unwrap(),
        Some(ConvergenceEffect::PublishResidency {
            status: ResidencyStatus::Draining,
            ..
        })
    ));

    inventory.members[0].residency = Some(LocalResidencyObservation {
        status: ResidencyStatus::Draining,
        expires_at_unix_ms: NOW + 50_000,
    });
    assert!(matches!(
        CellConvergenceEngine
            .decide(&authority, &inventory, NOW)
            .unwrap(),
        Some(ConvergenceEffect::InstallRouteCatalog {
            kind: RouteInstallKind::FullReplacement,
            ..
        })
    ));

    inventory.installed_routes = Some(installed_empty());
    inventory.generation_observation = Some(generation_observation(1, empty_digest()));
    assert!(matches!(
        CellConvergenceEngine
            .decide(&authority, &inventory, NOW)
            .unwrap(),
        Some(ConvergenceEffect::DrainMember { .. })
    ));
}

#[test]
fn replacement_is_successor_first_and_predecessor_retires_after_route_swap() {
    let predecessor_assignment = assignment(1, 1);
    let successor_assignment = assignment(1, 2);
    let mut projection = projection(vec![successor_assignment.clone()]);
    let route = ConvergenceRouteMember {
        route_member_key: "route.member.successor".to_owned(),
        unit_key: successor_assignment.unit_key.clone(),
        unit_definition_revision: 1,
        replica_key: successor_assignment.replica_key.clone(),
        assignment_epoch: 2,
        cell_key: projection.cell.cell_key.clone(),
        cell_generation_key: projection.cell.cell_generation_key.clone(),
        slice_key: successor_assignment.members[0].slice_key.clone(),
        lane: ChamberLane::Business,
        member_chamber_key: "chamber.successor".to_owned(),
        image_digest: digest("successor"),
        image_epoch: 2,
        valid_until_unix_ms: NOW + 50_000,
    };
    projection.route_catalog = vec![ConvergenceRouteGroup {
        responsibility_kind: "task".to_owned(),
        responsibility_key: "task.business.execute".to_owned(),
        members: vec![route],
    }];
    refresh_digest(&mut projection);
    let authority = ConvergenceAuthority::Current(Box::new(projection));
    let predecessor = ready_local(&predecessor_assignment);
    let mut inventory = inventory();
    inventory.generation_observation = Some(generation_observation(1, empty_digest()));
    inventory.members = vec![predecessor.clone()];
    inventory.installed_routes = Some(installed_empty());

    assert!(matches!(
        CellConvergenceEngine
            .decide(&authority, &inventory, NOW)
            .unwrap(),
        Some(ConvergenceEffect::RequestActivationGrant { .. })
    ));

    inventory.members.push(ready_local(&successor_assignment));
    let route_effect = CellConvergenceEngine
        .decide(&authority, &inventory, NOW)
        .unwrap();
    let Some(ConvergenceEffect::InstallRouteCatalog {
        route_epoch,
        membership_digest,
        exact_digest,
        groups,
        ..
    }) = route_effect
    else {
        panic!("successor route must install before predecessor drain");
    };
    inventory.installed_routes = Some(InstalledRouteCatalog {
        route_epoch,
        membership_digest,
        exact_digest: exact_digest.clone(),
        routed_members: BTreeSet::from([(
            successor_assignment.replica_key.clone(),
            2,
            successor_assignment.members[0].slice_key.clone(),
        )]),
    });
    assert_eq!(groups.len(), 1);
    inventory.generation_observation = Some(generation_observation(1, exact_digest));
    assert!(matches!(
        CellConvergenceEngine.decide(&authority, &inventory, NOW).unwrap(),
        Some(ConvergenceEffect::PublishResidency {
            status: ResidencyStatus::Draining,
            ref chamber_key,
            ..
        }) if chamber_key == predecessor.chamber_key.as_ref().unwrap()
    ));
    inventory.members[0].residency = Some(LocalResidencyObservation {
        status: ResidencyStatus::Draining,
        expires_at_unix_ms: NOW + 50_000,
    });
    assert!(matches!(
        CellConvergenceEngine.decide(&authority, &inventory, NOW).unwrap(),
        Some(ConvergenceEffect::DrainMember { ref chamber_key })
            if chamber_key == predecessor.chamber_key.as_ref().unwrap()
    ));
}

#[test]
fn validity_only_route_refresh_preserves_local_epoch() {
    let assignment = assignment(1, 1);
    let mut projection = projection(vec![assignment.clone()]);
    projection.route_catalog = vec![ConvergenceRouteGroup {
        responsibility_kind: "task".to_owned(),
        responsibility_key: "task.business.execute".to_owned(),
        members: vec![ConvergenceRouteMember {
            route_member_key: "route.member.current".to_owned(),
            unit_key: assignment.unit_key.clone(),
            unit_definition_revision: 1,
            replica_key: assignment.replica_key.clone(),
            assignment_epoch: 1,
            cell_key: projection.cell.cell_key.clone(),
            cell_generation_key: projection.cell.cell_generation_key.clone(),
            slice_key: assignment.members[0].slice_key.clone(),
            lane: ChamberLane::Business,
            member_chamber_key: "chamber.current".to_owned(),
            image_digest: digest("current"),
            image_epoch: 1,
            valid_until_unix_ms: NOW + 50_000,
        }],
    }];
    refresh_digest(&mut projection);
    let mut inventory = inventory();
    inventory.generation_observation = Some(generation_observation(1, empty_digest()));
    inventory.members = vec![ready_local(&assignment)];
    inventory.installed_routes = Some(installed_empty());
    let first = CellConvergenceEngine
        .decide(
            &ConvergenceAuthority::Current(Box::new(projection.clone())),
            &inventory,
            NOW,
        )
        .unwrap();
    let Some(ConvergenceEffect::InstallRouteCatalog {
        route_epoch,
        membership_digest,
        exact_digest,
        ..
    }) = first
    else {
        panic!("initial route catalog must be installed");
    };
    inventory.installed_routes = Some(InstalledRouteCatalog {
        route_epoch,
        membership_digest,
        exact_digest: exact_digest.clone(),
        routed_members: BTreeSet::from([(
            assignment.replica_key.clone(),
            1,
            assignment.members[0].slice_key.clone(),
        )]),
    });
    inventory.generation_observation = Some(generation_observation(1, exact_digest));
    projection.route_catalog[0].members[0].valid_until_unix_ms += 5_000;
    refresh_digest(&mut projection);
    inventory.members[0].residency = Some(LocalResidencyObservation {
        status: ResidencyStatus::Ready,
        expires_at_unix_ms: NOW + 30_000,
    });

    let effect = CellConvergenceEngine
        .decide(
            &ConvergenceAuthority::Current(Box::new(projection)),
            &inventory,
            NOW,
        )
        .unwrap();
    assert!(
        matches!(
            effect,
            Some(ConvergenceEffect::InstallRouteCatalog {
                kind: RouteInstallKind::ValidityOnly,
                route_epoch: 2,
                ..
            })
        ),
        "unexpected effect: {effect:?}"
    );
}

#[test]
fn withdrawn_pre_ready_activation_follows_exact_local_custody() {
    let assignment = assignment(1, 1);
    let authority = ConvergenceAuthority::Current(Box::new(projection(Vec::new())));
    let mut inventory = inventory();
    inventory.generation_observation = Some(generation_observation(0, empty_digest()));
    inventory.installed_routes = Some(installed_empty());

    let mut pending = local_member(&assignment, LocalMemberState::GrantPending);
    pending.activation_grant_key = Some("activation-grant.pending".to_owned());
    inventory.members = vec![pending];
    assert_eq!(
        CellConvergenceEngine
            .decide(&authority, &inventory, NOW)
            .unwrap(),
        Some(ConvergenceEffect::CancelPendingActivation {
            replica_key: assignment.replica_key.clone(),
            assignment_epoch: assignment.assignment_epoch,
            slice_key: assignment.members[0].slice_key.clone(),
        })
    );

    let mut prepared = local_member(&assignment, LocalMemberState::Materializing);
    prepared.chamber_key = Some("chamber.prepared".to_owned());
    prepared.activation_grant_key = Some("activation-grant.prepared".to_owned());
    inventory.members = vec![prepared];
    inventory.generation_observation = Some(generation_observation(1, empty_digest()));
    assert_eq!(
        CellConvergenceEngine
            .decide(&authority, &inventory, NOW)
            .unwrap(),
        Some(ConvergenceEffect::CancelPreparedActivation {
            replica_key: assignment.replica_key.clone(),
            assignment_epoch: assignment.assignment_epoch,
            slice_key: assignment.members[0].slice_key.clone(),
            chamber_key: "chamber.prepared".to_owned(),
        })
    );
}

#[test]
fn stopped_member_is_forgotten_only_after_stopped_residency() {
    let assignment = assignment(1, 1);
    let authority = ConvergenceAuthority::Current(Box::new(projection(Vec::new())));
    let mut stopped = local_member(&assignment, LocalMemberState::Stopped);
    stopped.residency = Some(LocalResidencyObservation {
        status: ResidencyStatus::Stopped,
        expires_at_unix_ms: NOW + 50_000,
    });
    let mut inventory = inventory();
    inventory.members = vec![stopped];
    inventory.generation_observation = Some(generation_observation(0, empty_digest()));
    inventory.installed_routes = Some(installed_empty());

    assert_eq!(
        CellConvergenceEngine
            .decide(&authority, &inventory, NOW)
            .unwrap(),
        Some(ConvergenceEffect::ForgetStoppedMember {
            replica_key: assignment.replica_key,
            assignment_epoch: assignment.assignment_epoch,
            slice_key: assignment.members[0].slice_key.clone(),
        })
    );
}

#[test]
fn stale_or_tampered_projection_is_rejected_without_local_effect() {
    let mut stale_projection = projection(Vec::new());
    stale_projection.authority_revision = 9;
    refresh_digest(&mut stale_projection);
    let error = CellConvergenceEngine
        .decide(
            &ConvergenceAuthority::Current(Box::new(stale_projection.clone())),
            &inventory(),
            NOW,
        )
        .unwrap_err();
    assert!(error.message.contains("rolled back"));

    stale_projection.authority_revision = 10;
    refresh_digest(&mut stale_projection);
    stale_projection.cell.slot_capacity += 1;
    let error = CellConvergenceEngine
        .decide(
            &ConvergenceAuthority::Current(Box::new(stale_projection)),
            &inventory(),
            NOW,
        )
        .unwrap_err();
    assert!(error.message.contains("digest"));

    let mut expired = projection(Vec::new());
    expired.cell.generation_expires_at_unix_ms = NOW;
    refresh_digest(&mut expired);
    let error = CellConvergenceEngine
        .decide(
            &ConvergenceAuthority::Current(Box::new(expired)),
            &inventory(),
            NOW,
        )
        .unwrap_err();
    assert!(error.message.contains("expired"));
}

#[test]
fn maximum_local_member_pressure_remains_bounded_and_churn_free() {
    let assignments = (0..MAXIMUM_LOCAL_MEMBERS)
        .map(|index| assignment(index, 1))
        .collect::<Vec<_>>();
    let projection = projection(assignments.clone());
    let mut inventory = inventory();
    inventory.members = assignments.iter().map(ready_local).collect();
    inventory.generation_observation = Some(generation_observation(
        u64::try_from(MAXIMUM_LOCAL_MEMBERS).unwrap(),
        empty_digest(),
    ));
    inventory.installed_routes = Some(installed_empty());

    assert_eq!(
        CellConvergenceEngine
            .decide(
                &ConvergenceAuthority::Current(Box::new(projection)),
                &inventory,
                NOW,
            )
            .unwrap(),
        None
    );
}

#[test]
fn maximum_route_group_pressure_produces_one_bounded_replacement() {
    let mut projection = projection(Vec::new());
    projection.route_catalog = (0..MAXIMUM_ROUTE_GROUPS)
        .map(|index| ConvergenceRouteGroup {
            responsibility_kind: "task".to_owned(),
            responsibility_key: format!("task.business.pressure.{index:04}"),
            members: vec![ConvergenceRouteMember {
                route_member_key: format!("route.member.pressure.{index:04}"),
                unit_key: "unit.remote.pressure".to_owned(),
                unit_definition_revision: 1,
                replica_key: "replica.remote.pressure.0001".to_owned(),
                assignment_epoch: 1,
                cell_key: "cell.remote.pressure".to_owned(),
                cell_generation_key: "cell-generation.remote.pressure.0001".to_owned(),
                slice_key: "slice.remote.pressure".to_owned(),
                lane: ChamberLane::Business,
                member_chamber_key: "chamber.remote.pressure".to_owned(),
                image_digest: digest("remote-pressure"),
                image_epoch: 1,
                valid_until_unix_ms: NOW + 50_000,
            }],
        })
        .collect();
    refresh_digest(&mut projection);
    let mut inventory = inventory();
    inventory.generation_observation = Some(generation_observation(0, empty_digest()));
    inventory.installed_routes = Some(installed_empty());

    let effect = CellConvergenceEngine
        .decide(
            &ConvergenceAuthority::Current(Box::new(projection)),
            &inventory,
            NOW,
        )
        .unwrap();
    assert!(matches!(
        effect,
        Some(ConvergenceEffect::InstallRouteCatalog {
            kind: RouteInstallKind::FullReplacement,
            groups,
            ..
        }) if groups.len() == MAXIMUM_ROUTE_GROUPS
    ));
}
