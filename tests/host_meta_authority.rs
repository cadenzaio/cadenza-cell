use cadenza_cell::{
    CellFailureCode, CellGenerationIdentity, ChamberRecord, ChamberServiceState,
    DirectRouteGroup, HostMetaAuthority, ProjectionAcknowledgement, RouteMemberBinding,
    RouteRejection, RouteSelection,
};
use cadenza_chamber::ChamberLane;
use cadenza_chamber::{RouteDelegationRequest, RouteSignalRequest};
use serde_json::json;

fn generation(key: &str) -> CellGenerationIdentity {
    CellGenerationIdentity {
        environment_key: "environment.local.primary".to_owned(),
        cell_key: "cell.local.control.1".to_owned(),
        cell_generation_key: key.to_owned(),
    }
}

fn chamber(key: &str, lane: ChamberLane, epoch: u64) -> ChamberRecord {
    ChamberRecord {
        chamber_key: key.to_owned(),
        replica_key: format!("replica.{key}"),
        source_slice_key: format!("slice.{key}"),
        lane,
        image_revision: 1,
        image_epoch: epoch,
        image_digest: digest(key.as_bytes()[0] as char),
        state: ChamberServiceState::Starting,
        support_slice_keys: vec![],
        declared_signal_keys: vec![],
        observed_signal_keys: vec![],
        declared_target_keys: vec![],
    }
}

fn source_chamber() -> ChamberRecord {
    let mut source = chamber("chamber.business.source.1", ChamberLane::Business, 1);
    source.declared_signal_keys = vec!["business.order.created".to_owned()];
    source.declared_target_keys = vec!["task.business.calculate-total".to_owned()];
    source
}

fn ready(authority: &mut HostMetaAuthority, key: &str) {
    authority
        .transition_chamber(key, ChamberServiceState::Ready)
        .unwrap();
}

fn bind_local(
    authority: &mut HostMetaAuthority,
    route_member_key: &str,
    chamber_key: &str,
) {
    let chamber = authority.chambers()[chamber_key].clone();
    let generation = authority.generation().clone();
    authority
        .bind_route_member(RouteMemberBinding {
            route_member_key: route_member_key.to_owned(),
            unit_key: "unit.local.test".to_owned(),
            unit_definition_revision: 1,
            replica_key: "replica.local.test.0001".to_owned(),
            target_cell_key: generation.cell_key,
            target_cell_generation_key: generation.cell_generation_key,
            target_slice_key: "slice.local.test".to_owned(),
            target_chamber_key: chamber_key.to_owned(),
            target_image_digest: chamber.image_digest,
            target_image_epoch: chamber.image_epoch,
            assignment_epoch: 1,
            responsibility_kind: if chamber_key.contains("audit") {
                "signal".to_owned()
            } else {
                "task".to_owned()
            },
            responsibility_key: if chamber_key.contains("audit") {
                "business.order.created".to_owned()
            } else {
                "task.business.calculate-total".to_owned()
            },
            lane: chamber.lane,
            valid_until_unix_ms: 4_000_000_000_000,
        })
        .unwrap();
}

fn remote_binding(kind: &str, responsibility_key: &str) -> RouteMemberBinding {
    RouteMemberBinding {
        route_member_key: format!("route-member.remote.{kind}.1"),
        unit_key: "unit.remote.test".to_owned(),
        unit_definition_revision: 1,
        replica_key: "replica.remote.test.0001".to_owned(),
        target_cell_key: "cell.remote.target.1".to_owned(),
        target_cell_generation_key: "cell-generation.remote.target.0001".to_owned(),
        target_slice_key: "slice.remote.test".to_owned(),
        target_chamber_key: "chamber.remote.test.1".to_owned(),
        target_image_digest: digest('9'),
        target_image_epoch: 1,
        assignment_epoch: 1,
        responsibility_kind: kind.to_owned(),
        responsibility_key: responsibility_key.to_owned(),
        lane: ChamberLane::TrustedControl,
        valid_until_unix_ms: 4_000_000_000_000,
    }
}

#[test]
fn route_responsibilities_apply_their_own_name_grammar() {
    let mut authority =
        HostMetaAuthority::new(generation("cell-generation.local.control.0001")).unwrap();
    authority
        .bind_route_member(remote_binding(
            "signal",
            "cadenza.reconciliation.authority_changed",
        ))
        .unwrap();
    authority
        .replace_signal_routes(
            "cadenza.reconciliation.authority_changed",
            vec![DirectRouteGroup {
                route_group_key: "route.signal.reconciliation-authority-changed"
                    .to_owned(),
                candidate_route_member_keys: vec![
                    "route-member.remote.signal.1".to_owned()
                ],
                selection: RouteSelection::SingleFixed,
                route_epoch: 1,
            }],
        )
        .unwrap();

    let mut authority =
        HostMetaAuthority::new(generation("cell-generation.local.control.0001")).unwrap();
    assert!(authority
        .bind_route_member(remote_binding(
            "task",
            "task.reconciliation.authority_changed",
        ))
        .is_err());
}

#[test]
fn generation_scopes_revisions_projections_and_evidence() {
    let mut authority =
        HostMetaAuthority::new(generation("cell-generation.local.control.0001")).unwrap();
    assert_eq!(authority.revision(), 1);
    authority.register_chamber(source_chamber()).unwrap();
    assert_eq!(authority.revision(), 2);
    assert_eq!(authority.evidence()[0].sequence, 1);
    assert_eq!(authority.evidence()[1].sequence, 2);
    assert_eq!(
        authority.evidence()[1].previous_evidence_digest,
        Some(authority.evidence()[0].evidence_digest.clone())
    );
    assert!(authority
        .evidence()
        .iter()
        .all(|evidence| evidence.cell_generation_key
            == "cell-generation.local.control.0001"));
}

#[test]
fn exact_projection_acknowledgement_controls_eligibility() {
    let mut authority = configured_authority();
    let projection = authority
        .publish_projection("chamber.business.source.1")
        .unwrap();
    assert!(!authority.is_eligible("chamber.business.source.1"));
    assert_eq!(projection.routes_by_target.len(), 1);
    assert_eq!(projection.routes_by_signal.len(), 1);

    let mut wrong = ProjectionAcknowledgement::from(&projection);
    wrong.projection_digest = digest('f');
    assert!(authority.acknowledge_projection(wrong).is_err());
    assert!(!authority.is_eligible("chamber.business.source.1"));

    authority
        .acknowledge_projection(ProjectionAcknowledgement::from(&projection))
        .unwrap();
    assert!(authority.is_eligible("chamber.business.source.1"));

    authority
        .replace_signal_routes(
            "business.order.created",
            vec![DirectRouteGroup {
                route_group_key: "route.signal.order-created.audit".to_owned(),
                candidate_route_member_keys: vec!["route-member.meta.audit.1".to_owned()],
                selection: RouteSelection::SingleFixed,
                route_epoch: 2,
            }],
        )
        .unwrap();
    assert!(!authority.is_eligible("chamber.business.source.1"));
}

#[test]
fn source_selection_is_validated_without_silent_reroute() {
    let mut authority = configured_authority();
    let projection = authority
        .publish_projection("chamber.business.source.1")
        .unwrap();
    authority
        .acknowledge_projection(ProjectionAcknowledgement::from(&projection))
        .unwrap();
    let decision = authority
        .validate_target_selection(
            "cell-generation.local.control.0001",
            "chamber.business.source.1",
            projection.projection_revision,
            "task.business.calculate-total",
            1,
            "route-member.business.target.1",
        )
        .unwrap();
    assert_eq!(decision.target_chamber_key, "chamber.business.target.1");

    assert_eq!(
        authority.validate_target_selection(
            "cell-generation.local.control.0001",
            "chamber.business.source.1",
            projection.projection_revision,
            "task.business.calculate-total",
            1,
            "route-member.business.other.1",
        ),
        Err(RouteRejection::StaleRoute)
    );
    assert_eq!(
        authority.validate_target_selection(
            "cell-generation.local.control.0002",
            "chamber.business.source.1",
            projection.projection_revision,
            "task.business.calculate-total",
            1,
            "route-member.business.target.1",
        ),
        Err(RouteRejection::CrossGeneration)
    );
}

#[test]
fn route_validity_refresh_is_private_and_expiry_rejects_new_affect() {
    let mut authority = configured_authority();
    let projection = authority
        .publish_projection("chamber.business.source.1")
        .unwrap();
    authority
        .acknowledge_projection(ProjectionAcknowledgement::from(&projection))
        .unwrap();
    assert!(!authority
        .chambers_requiring_projection()
        .contains(&"chamber.business.source.1".to_owned()));

    let mut binding = authority.route_members()["route-member.business.target.1"].clone();
    binding.valid_until_unix_ms = 2_000;
    authority.bind_route_member(binding).unwrap();
    assert!(!authority
        .chambers_requiring_projection()
        .contains(&"chamber.business.source.1".to_owned()));
    assert!(authority
        .evidence()
        .last()
        .is_some_and(|evidence| evidence.kind == "route_member_validity_refreshed"));

    assert!(authority
        .validate_target_selection_at(
            "cell-generation.local.control.0001",
            "chamber.business.source.1",
            projection.projection_revision,
            "task.business.calculate-total",
            1,
            "route-member.business.target.1",
            1_999,
        )
        .is_ok());
    assert_eq!(
        authority.validate_target_selection_at(
            "cell-generation.local.control.0001",
            "chamber.business.source.1",
            projection.projection_revision,
            "task.business.calculate-total",
            1,
            "route-member.business.target.1",
            2_000,
        ),
        Err(RouteRejection::StaleRoute)
    );
}

#[test]
fn addressed_local_requests_bind_source_image_and_route_group() {
    let mut authority = configured_authority();
    let projection = authority
        .publish_projection("chamber.business.source.1")
        .unwrap();
    authority
        .acknowledge_projection(ProjectionAcknowledgement::from(&projection))
        .unwrap();
    let mut request = RouteDelegationRequest {
        cell_generation_key: "cell-generation.local.control.0001".to_owned(),
        source_chamber_key: "chamber.business.source.1".to_owned(),
        source_image_epoch: 1,
        projection_revision: projection.projection_revision,
        target_key: "task.business.calculate-total".to_owned(),
        route_group_key: "route.target.calculate-total".to_owned(),
        route_epoch: 1,
        selected_route_member_key: "route-member.business.target.1".to_owned(),
        context: json!({"order": 1}),
        initiating_subject: "subject.test".to_owned(),
        runtime_principal: "principal.test".to_owned(),
        trace_key: "trace.10000000-0000-4000-8000-000000000001".to_owned(),
        source_graph_execution_key:
            "graph-execution.10000000-0000-4000-8000-000000000002".to_owned(),
        source_effect_key: "task-execution.10000000-0000-4000-8000-000000000003"
            .to_owned(),
        source_inquiry_key: None,
        idempotency_key: "idempotency.test.1".to_owned(),
        deadline_unix_ms: 4_000_000_000_000,
        maximum_result_bytes: 1_048_576,
    };
    assert!(authority.validate_route_delegation(&request).is_ok());
    request.source_effect_key =
        "signal-emission.10000000-0000-4000-8000-000000000003".to_owned();
    assert_eq!(
        authority.validate_route_delegation(&request),
        Err(RouteRejection::CausalIdentityInvalid)
    );
    request.source_effect_key =
        "task-execution.10000000-0000-4000-8000-000000000003".to_owned();
    request.route_group_key = "route.target.forged".to_owned();
    assert_eq!(
        authority.validate_route_delegation(&request),
        Err(RouteRejection::StaleRoute)
    );
    request.route_group_key = "route.target.calculate-total".to_owned();
    request.source_image_epoch = 2;
    assert_eq!(
        authority.validate_route_delegation(&request),
        Err(RouteRejection::SourceNotEligible)
    );
}

#[test]
fn addressed_signal_request_validates_exact_projected_candidate() {
    let mut authority = configured_authority();
    let audit_projection = authority
        .publish_projection("chamber.meta.audit.1")
        .unwrap();
    authority
        .acknowledge_projection(ProjectionAcknowledgement::from(&audit_projection))
        .unwrap();
    let projection = authority
        .publish_projection("chamber.business.source.1")
        .unwrap();
    authority
        .acknowledge_projection(ProjectionAcknowledgement::from(&projection))
        .unwrap();
    let mut request = RouteSignalRequest {
        cell_generation_key: "cell-generation.local.control.0001".to_owned(),
        source_chamber_key: "chamber.business.source.1".to_owned(),
        source_image_epoch: 1,
        projection_revision: projection.projection_revision,
        signal_key: "business.order.created".to_owned(),
        route_group_key: "route.signal.order-created.audit".to_owned(),
        route_epoch: 1,
        selected_route_member_key: "route-member.meta.audit.1".to_owned(),
        context: json!({"order": 1}),
        initiating_subject: "subject.test".to_owned(),
        runtime_principal: "principal.test".to_owned(),
        trace_key: "trace.10000000-0000-4000-8000-000000000001".to_owned(),
        source_graph_execution_key:
            "graph-execution.10000000-0000-4000-8000-000000000002".to_owned(),
        source_effect_key: "signal-emission.10000000-0000-4000-8000-000000000003"
            .to_owned(),
        source_signal_emission_key:
            "signal-emission.10000000-0000-4000-8000-000000000003".to_owned(),
        idempotency_key: "idempotency.test.1".to_owned(),
        deadline_unix_ms: 4_000_000_000_000,
    };
    assert!(authority.validate_route_signal(&request).is_ok());
    request.source_effect_key =
        "signal-emission.10000000-0000-4000-8000-000000000004".to_owned();
    assert_eq!(
        authority.validate_route_signal(&request),
        Err(RouteRejection::CausalIdentityInvalid)
    );
    request.source_effect_key = request.source_signal_emission_key.clone();
    request.selected_route_member_key = "route-member.business.target.1".to_owned();
    assert_eq!(
        authority.validate_route_signal(&request),
        Err(RouteRejection::StaleRoute)
    );
}

#[test]
fn current_host_truth_distinguishes_drain_from_stale_route() {
    let mut authority = configured_authority();
    let projection = authority
        .publish_projection("chamber.business.source.1")
        .unwrap();
    authority
        .acknowledge_projection(ProjectionAcknowledgement::from(&projection))
        .unwrap();
    authority
        .transition_chamber("chamber.business.target.1", ChamberServiceState::Draining)
        .unwrap();
    assert_eq!(
        authority.validate_target_selection(
            "cell-generation.local.control.0001",
            "chamber.business.source.1",
            projection.projection_revision,
            "task.business.calculate-total",
            1,
            "route-member.business.target.1",
        ),
        Err(RouteRejection::TargetDraining)
    );
}

#[test]
fn route_epoch_change_rejects_the_previous_applied_selection() {
    let mut authority = configured_authority();
    let projection = authority
        .publish_projection("chamber.business.source.1")
        .unwrap();
    authority
        .acknowledge_projection(ProjectionAcknowledgement::from(&projection))
        .unwrap();
    authority
        .set_target_route(
            "task.business.calculate-total",
            DirectRouteGroup {
                route_group_key: "route.target.calculate-total".to_owned(),
                candidate_route_member_keys: vec![
                    "route-member.business.target.1".to_owned()
                ],
                selection: RouteSelection::SingleFixed,
                route_epoch: 2,
            },
        )
        .unwrap();
    assert_eq!(
        authority.validate_target_selection(
            "cell-generation.local.control.0001",
            "chamber.business.source.1",
            projection.projection_revision,
            "task.business.calculate-total",
            1,
            "route-member.business.target.1",
        ),
        Err(RouteRejection::StaleRoute)
    );
}

#[test]
fn delegation_routes_cannot_cross_layers() {
    let mut authority =
        HostMetaAuthority::new(generation("cell-generation.local.control.0001")).unwrap();
    authority.register_chamber(source_chamber()).unwrap();
    authority
        .register_chamber(chamber(
            "chamber.meta.target.1",
            ChamberLane::MetaSupport,
            1,
        ))
        .unwrap();
    ready(&mut authority, "chamber.business.source.1");
    ready(&mut authority, "chamber.meta.target.1");
    bind_local(
        &mut authority,
        "route-member.meta.target.1",
        "chamber.meta.target.1",
    );
    authority
        .set_target_route(
            "task.business.calculate-total",
            DirectRouteGroup {
                route_group_key: "route.target.calculate-total".to_owned(),
                candidate_route_member_keys: vec!["route-member.meta.target.1".to_owned()],
                selection: RouteSelection::SingleFixed,
                route_epoch: 1,
            },
        )
        .unwrap();
    assert!(authority
        .publish_projection("chamber.business.source.1")
        .is_err());
}

#[test]
fn signal_routes_reject_unapproved_cross_lane_directions_before_mutation() {
    let denied_directions = [
        (ChamberLane::MetaSupport, ChamberLane::Business),
        (ChamberLane::MetaSupport, ChamberLane::TrustedControl),
        (ChamberLane::TrustedControl, ChamberLane::Business),
        (ChamberLane::TrustedControl, ChamberLane::MetaSupport),
        (ChamberLane::Business, ChamberLane::TrustedControl),
    ];

    for (index, (source_lane, target_lane)) in denied_directions.into_iter().enumerate() {
        let mut authority =
            HostMetaAuthority::new(generation("cell-generation.local.control.0001"))
                .unwrap();
        let source_key = format!("chamber.source.{index}");
        let target_key = format!("chamber.target.{index}");
        let mut source = chamber(&source_key, source_lane, 1);
        source.declared_signal_keys = vec!["system.event".to_owned()];
        authority.register_chamber(source).unwrap();
        authority
            .register_chamber(chamber(&target_key, target_lane, 1))
            .unwrap();
        let route_member_key = format!("route-member.target.{index}");
        bind_local(&mut authority, &route_member_key, &target_key);
        let revision = authority.revision();

        let error = authority
            .replace_signal_routes(
                "system.event",
                vec![DirectRouteGroup {
                    route_group_key: "route.signal.system-event".to_owned(),
                    candidate_route_member_keys: vec![route_member_key],
                    selection: RouteSelection::SingleFixed,
                    route_epoch: 1,
                }],
            )
            .unwrap_err();

        assert_eq!(error.code, CellFailureCode::RouteRejected);
        assert_eq!(authority.revision(), revision);
    }
}

#[test]
fn signal_routes_allow_same_lane_and_business_to_meta_support() {
    for (index, (source_lane, target_lane)) in [
        (ChamberLane::Business, ChamberLane::Business),
        (ChamberLane::MetaSupport, ChamberLane::MetaSupport),
        (ChamberLane::TrustedControl, ChamberLane::TrustedControl),
        (ChamberLane::Business, ChamberLane::MetaSupport),
    ]
    .into_iter()
    .enumerate()
    {
        let mut authority =
            HostMetaAuthority::new(generation("cell-generation.local.control.0001"))
                .unwrap();
        let source_key = format!("chamber.source.{index}");
        let target_key = format!("chamber.target.{index}");
        let mut source = chamber(&source_key, source_lane, 1);
        source.declared_signal_keys = vec!["system.event".to_owned()];
        authority.register_chamber(source).unwrap();
        authority
            .register_chamber(chamber(&target_key, target_lane, 1))
            .unwrap();
        let route_member_key = format!("route-member.target.{index}");
        bind_local(&mut authority, &route_member_key, &target_key);

        authority
            .replace_signal_routes(
                "system.event",
                vec![DirectRouteGroup {
                    route_group_key: "route.signal.system-event".to_owned(),
                    candidate_route_member_keys: vec![route_member_key],
                    selection: RouteSelection::SingleFixed,
                    route_epoch: 1,
                }],
            )
            .unwrap();
    }
}

#[test]
fn fixture_projection_digest_matches_the_neutral_authority() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../docs/contracts/local-orchestration/fixtures/v0-local-orchestration.json"
    ))
    .unwrap();
    let projection: cadenza_cell::ChamberAuthorityProjection =
        serde_json::from_value(fixture["case"]["projection"].clone()).unwrap();
    assert_eq!(
        cadenza_cell::host_authority_projection_digest(&projection).unwrap(),
        projection.projection_digest
    );
    let acknowledgement: ProjectionAcknowledgement =
        serde_json::from_value(fixture["case"]["acknowledgement"].clone()).unwrap();
    assert_eq!(
        acknowledgement,
        ProjectionAcknowledgement::from(&projection)
    );
    let delegation: RouteDelegationRequest =
        serde_json::from_value(fixture["case"]["route_delegation_request"].clone())
            .unwrap();
    let signal: RouteSignalRequest =
        serde_json::from_value(fixture["case"]["route_signal_request"].clone()).unwrap();
    assert_eq!(delegation.route_group_key, "route.target.calculate-total");
    assert_eq!(signal.route_group_key, "route.signal.order-created.audit");
}

fn configured_authority() -> HostMetaAuthority {
    let mut authority =
        HostMetaAuthority::new(generation("cell-generation.local.control.0001")).unwrap();
    authority.register_chamber(source_chamber()).unwrap();
    authority
        .register_chamber(chamber(
            "chamber.business.target.1",
            ChamberLane::Business,
            1,
        ))
        .unwrap();
    authority
        .register_chamber(chamber("chamber.meta.audit.1", ChamberLane::MetaSupport, 1))
        .unwrap();
    ready(&mut authority, "chamber.business.source.1");
    ready(&mut authority, "chamber.business.target.1");
    ready(&mut authority, "chamber.meta.audit.1");
    bind_local(
        &mut authority,
        "route-member.business.target.1",
        "chamber.business.target.1",
    );
    bind_local(
        &mut authority,
        "route-member.meta.audit.1",
        "chamber.meta.audit.1",
    );
    authority
        .set_target_route(
            "task.business.calculate-total",
            DirectRouteGroup {
                route_group_key: "route.target.calculate-total".to_owned(),
                candidate_route_member_keys: vec![
                    "route-member.business.target.1".to_owned()
                ],
                selection: RouteSelection::SingleFixed,
                route_epoch: 1,
            },
        )
        .unwrap();
    authority
        .replace_signal_routes(
            "business.order.created",
            vec![DirectRouteGroup {
                route_group_key: "route.signal.order-created.audit".to_owned(),
                candidate_route_member_keys: vec!["route-member.meta.audit.1".to_owned()],
                selection: RouteSelection::SingleFixed,
                route_epoch: 1,
            }],
        )
        .unwrap();
    let target_projection = authority
        .publish_projection("chamber.business.target.1")
        .unwrap();
    authority
        .acknowledge_projection(ProjectionAcknowledgement::from(&target_projection))
        .unwrap();
    authority
}

fn digest(character: char) -> String {
    let normalized = if character.is_ascii_hexdigit() {
        character.to_ascii_lowercase()
    } else {
        'a'
    };
    format!("sha256:{}", normalized.to_string().repeat(64))
}
