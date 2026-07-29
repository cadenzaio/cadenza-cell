use std::cell::RefCell;
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use cadenza_cell::{
    ActorAssignment, ActorAssignmentRelinquishRequest, ActorAssignmentRelinquishResult,
    ActorLifecycleEvidence, ActorLifecycleEvidenceSink, ActorOwnerResolutionRequest,
    ActorOwnerResolver, ActorStatePersistenceProvider, CellError, CellFailureCode,
    CellGenerationIdentity, CellOrchestrator, ChamberControl, ChamberRecord,
    ChamberServiceState, DirectRouteGroup, DisconnectedPeerTransport,
    DistributionAuthorityReader, DistributionCell, DistributionExecutionEvidence,
    DistributionExecutionEvidenceSink, HostMetaAuthority, PeerRouteTransport,
    ReplicaDistributionProjection, RouteDecision, RouteMember, RouteMemberBinding,
    RouteRejection, RouteSelection, RuntimeSliceProjection,
};
use cadenza_chamber::{
    ActorExecutionAncestry, ActorMutationCommitOutcome, ActorMutationCommitRequest,
    ActorMutationCommitResult, ActorMutationOutcomeRequest, ActorMutationOutcomeResult,
    ActorMutationStatus, ActorResidencyGrant, ActorStateHydrationRequest,
    ActorStateHydrationResult, ActorStateStatus, ChamberAuthorityProjection,
    ChamberError, ChamberFailureCode, ChamberLane, DelegationOutcome,
    DelegationOutcomeKind, DelegationRequest, ProjectionAcknowledgement,
    RouteDelegationRequest, RouteSignalRequest, RouteTransportBroker, SignalOutcome,
    SignalRequest,
};
use serde_json::{json, Value};

struct RecordingControl {
    chamber_key: String,
    events: Rc<RefCell<Vec<String>>>,
    projections: Rc<RefCell<Vec<ChamberAuthorityProjection>>>,
}

struct RecordingPeerTransport {
    events: Rc<RefCell<Vec<String>>>,
}

struct RouteAuthority {
    members: Vec<RouteMember>,
}

struct AcceptEvidence;

impl DistributionExecutionEvidenceSink for AcceptEvidence {
    fn append_distribution_execution_evidence(
        &self,
        _evidence: &DistributionExecutionEvidence,
    ) -> Result<(), CellError> {
        Ok(())
    }
}

struct RejectEvidence;

struct RecordingActorPersistence {
    operations: Rc<RefCell<Vec<&'static str>>>,
}

impl ActorStatePersistenceProvider for RecordingActorPersistence {
    fn hydrate(
        &self,
        request: &ActorStateHydrationRequest,
    ) -> Result<ActorStateHydrationResult, CellError> {
        self.operations.borrow_mut().push("hydrate");
        Ok(ActorStateHydrationResult {
            contract: "cadenza.actor-state-hydration-result".to_owned(),
            version: "1.0.0".to_owned(),
            environment_key: request.authority.environment_key.clone(),
            actor_object_key: request.authority.actor_object_key.clone(),
            actor_state_key_digest: request.authority.actor_state_key_digest.clone(),
            actor_assignment_epoch: request.authority.actor_assignment_epoch,
            state_status: ActorStateStatus::Absent,
            state_version: 0,
            durable_state: None,
            state_digest: None,
            hydrated_at_unix_ms: request.requested_at_unix_ms,
        })
    }

    fn commit(
        &self,
        request: &ActorMutationCommitRequest,
    ) -> Result<ActorMutationCommitResult, CellError> {
        self.operations.borrow_mut().push("commit");
        Ok(ActorMutationCommitResult {
            contract: "cadenza.actor-mutation-commit-result".to_owned(),
            version: "1.0.0".to_owned(),
            actor_mutation_key: request.actor_mutation_key.clone(),
            environment_key: request.authority.environment_key.clone(),
            actor_object_key: request.authority.actor_object_key.clone(),
            actor_state_key_digest: request.authority.actor_state_key_digest.clone(),
            actor_assignment_epoch: request.authority.actor_assignment_epoch,
            expected_state_version: request.expected_state_version,
            committed_state_version: request.expected_state_version + 1,
            state_digest: request.next_state_digest.clone(),
            result: request.result.clone(),
            result_digest: request.result_digest.clone(),
            outcome: ActorMutationCommitOutcome::Committed,
            committed_at_unix_ms: request.requested_at_unix_ms,
        })
    }

    fn resolve_outcome(
        &self,
        request: &ActorMutationOutcomeRequest,
    ) -> Result<ActorMutationOutcomeResult, CellError> {
        self.operations.borrow_mut().push("outcome");
        Ok(ActorMutationOutcomeResult {
            contract: "cadenza.actor-mutation-outcome-result".to_owned(),
            version: "1.0.0".to_owned(),
            actor_mutation_key: request.actor_mutation_key.clone(),
            environment_key: request.authority.environment_key.clone(),
            actor_object_key: request.authority.actor_object_key.clone(),
            actor_state_key_digest: request.authority.actor_state_key_digest.clone(),
            actor_assignment_epoch: request.authority.actor_assignment_epoch,
            status: ActorMutationStatus::NotFound,
            expected_state_version: None,
            committed_state_version: None,
            state_digest: None,
            result: Value::Null,
            result_digest: None,
            committed_at_unix_ms: None,
            resolved_at_unix_ms: request.requested_at_unix_ms,
        })
    }
}

impl DistributionExecutionEvidenceSink for RejectEvidence {
    fn append_distribution_execution_evidence(
        &self,
        _evidence: &DistributionExecutionEvidence,
    ) -> Result<(), CellError> {
        Err(CellError::new(
            CellFailureCode::CustodyCapacityExceeded,
            "distribution evidence capacity exhausted",
        ))
    }
}

impl DistributionAuthorityReader for RouteAuthority {
    fn read_cell(
        &self,
        _environment_key: &str,
        _cell_key: &str,
    ) -> Result<DistributionCell, CellError> {
        Err(test_unavailable())
    }

    fn cell_generation_is_current_ready(
        &self,
        _environment_key: &str,
        _cell_key: &str,
        _cell_generation_key: &str,
        _at_unix_ms: u64,
    ) -> Result<bool, CellError> {
        Err(test_unavailable())
    }

    fn read_runtime_slice(
        &self,
        _environment_key: &str,
        _slice_key: &str,
    ) -> Result<RuntimeSliceProjection, CellError> {
        Err(test_unavailable())
    }

    fn read_replica_projection(
        &self,
        _environment_key: &str,
        _replica_key: &str,
    ) -> Result<ReplicaDistributionProjection, CellError> {
        Err(test_unavailable())
    }

    fn read_route_members(
        &self,
        _environment_key: &str,
        responsibility_kind: &str,
        responsibility_key: &str,
        route_epoch: u64,
    ) -> Result<Vec<RouteMember>, CellError> {
        Ok(self
            .members
            .iter()
            .filter(|member| {
                member.responsibility_kind == responsibility_kind
                    && member.responsibility_key == responsibility_key
            })
            .cloned()
            .map(|mut member| {
                member.route_epoch = route_epoch;
                member
            })
            .collect())
    }
}

impl PeerRouteTransport for RecordingPeerTransport {
    fn delegate_peer(
        &mut self,
        decision: &RouteDecision,
        request: &RouteDelegationRequest,
        _distribution_execution_key: &str,
    ) -> Result<DelegationOutcome, ChamberError> {
        self.events.borrow_mut().push(format!(
            "peer-delegate:{}:{}:{}",
            decision.target_cell_key, decision.target_chamber_key, request.target_key
        ));
        Ok(DelegationOutcome {
            outcome: DelegationOutcomeKind::Fulfilled,
            execution_started: true,
            result: Some(request.context.clone()),
            failure: None,
        })
    }

    fn signal_peer(
        &mut self,
        decision: &RouteDecision,
        request: &RouteSignalRequest,
        _distribution_execution_key: &str,
    ) -> Result<SignalOutcome, ChamberError> {
        self.events.borrow_mut().push(format!(
            "peer-signal:{}:{}:{}",
            decision.target_cell_key, decision.target_chamber_key, request.signal_key
        ));
        Ok(SignalOutcome {
            accepted: true,
            execution_started: true,
            failure: None,
        })
    }
}

impl ChamberControl for RecordingControl {
    fn apply_projection(
        &mut self,
        projection: ChamberAuthorityProjection,
    ) -> Result<ProjectionAcknowledgement, cadenza_cell::CellError> {
        self.events.borrow_mut().push(format!(
            "apply:{}:{}",
            self.chamber_key, projection.projection_revision
        ));
        self.projections.borrow_mut().push(projection.clone());
        Ok(ProjectionAcknowledgement::from(&projection))
    }

    fn drain(&mut self) -> Result<(), cadenza_cell::CellError> {
        self.events
            .borrow_mut()
            .push(format!("drain:{}", self.chamber_key));
        Ok(())
    }

    fn stop(&mut self) -> Result<(), cadenza_cell::CellError> {
        self.events
            .borrow_mut()
            .push(format!("stop:{}", self.chamber_key));
        Ok(())
    }

    fn delegate(
        &mut self,
        request: DelegationRequest,
        _route_transport: &mut dyn RouteTransportBroker,
    ) -> Result<DelegationOutcome, cadenza_cell::CellError> {
        assert!(!request.creates_trace);
        assert_ne!(request.idempotency_key, request.ingress_key);
        assert!(request.idempotency_key.starts_with("idempotency."));
        assert!(request.transport_attempt_key.is_none());
        assert!(request
            .distribution_execution_key
            .as_deref()
            .is_some_and(|key| cadenza_chamber::valid_execution_key(
                key,
                "distribution-execution"
            )));
        self.events.borrow_mut().push(format!(
            "delegate:{}:{}",
            self.chamber_key, request.task_key
        ));
        Ok(DelegationOutcome {
            outcome: DelegationOutcomeKind::Fulfilled,
            execution_started: true,
            result: Some(request.context),
            failure: None,
        })
    }

    fn deliver_signal(
        &mut self,
        request: SignalRequest,
        no_forward: bool,
        _route_transport: &mut dyn RouteTransportBroker,
    ) -> Result<SignalOutcome, cadenza_cell::CellError> {
        if request.creates_trace {
            assert_eq!(request.idempotency_key, request.ingress_key);
            assert!(request.source_graph_execution_key.is_none());
            assert!(request.source_effect_key.is_none());
            assert!(request.source_signal_emission_key.is_none());
        } else {
            assert_ne!(request.idempotency_key, request.ingress_key);
            assert!(request.idempotency_key.starts_with("idempotency."));
        }
        assert!(request.transport_attempt_key.is_none());
        assert_eq!(
            request.source_effect_key,
            request.source_signal_emission_key
        );
        self.events.borrow_mut().push(format!(
            "signal:{}:{}:{}",
            self.chamber_key, request.signal, no_forward
        ));
        Ok(SignalOutcome {
            accepted: true,
            execution_started: true,
            failure: None,
        })
    }
}

#[test]
fn host_stem_ingress_requires_exact_ready_source_and_support_and_never_forwards() {
    let events = Rc::new(RefCell::new(Vec::new()));
    let projections = Rc::new(RefCell::new(Vec::new()));
    let authority = HostMetaAuthority::new(generation()).unwrap();
    let mut orchestrator = CellOrchestrator::new(
        authority,
        Box::new(DisconnectedPeerTransport),
        Arc::new(AcceptEvidence),
    );
    let mut source = record(
        "chamber.stem.source.1",
        vec!["task.authority.reconciliation.execute-action"],
    );
    source.replica_key = "replica.meta.reconciliation-stem.0001".to_owned();
    source.source_slice_key = "slice.meta.reconciliation-stem.v0".to_owned();
    source.lane = ChamberLane::TrustedControl;
    source.support_slice_keys = vec!["slice.authority-access.v0".to_owned()];
    source.observed_signal_keys = vec![
        "cadenza.reconciliation.authority_changed".to_owned(),
        "cadenza.reconciliation.safety_tick".to_owned(),
    ];
    orchestrator
        .register_ready(
            source,
            control("chamber.stem.source.1", &events, &projections),
        )
        .unwrap();
    assert!(orchestrator
        .deliver_reconciliation_stem_signal(host_stem_signal())
        .is_err());

    let mut support = record("chamber.stem.authority.1", vec![]);
    support.replica_key = "replica.meta.reconciliation-stem.0001".to_owned();
    support.source_slice_key = "slice.authority-access.v0".to_owned();
    support.lane = ChamberLane::TrustedControl;
    orchestrator
        .register_ready(
            support,
            control("chamber.stem.authority.1", &events, &projections),
        )
        .unwrap();
    assert!(
        orchestrator
            .deliver_reconciliation_stem_signal(host_stem_signal())
            .unwrap()
            .accepted
    );
    assert!(events.borrow().iter().any(|event| event
        == "signal:chamber.stem.source.1:cadenza.reconciliation.safety_tick:true"));

    let mut hostile = host_stem_signal();
    hostile.signal = "business.order.created".to_owned();
    assert!(orchestrator
        .deliver_reconciliation_stem_signal(hostile)
        .is_err());
}

#[test]
fn replacement_publishes_successor_before_predecessor_drain_and_stop() {
    let events = Rc::new(RefCell::new(Vec::new()));
    let source_projections = Rc::new(RefCell::new(Vec::new()));
    let predecessor_projections = Rc::new(RefCell::new(Vec::new()));
    let successor_projections = Rc::new(RefCell::new(Vec::new()));
    let authority = HostMetaAuthority::new(generation()).unwrap();
    let mut orchestrator = CellOrchestrator::new(
        authority,
        Box::new(DisconnectedPeerTransport),
        Arc::new(AcceptEvidence),
    );

    orchestrator
        .register_ready(
            record("chamber.business.source.1", vec!["task.calculate-total"]),
            control("chamber.business.source.1", &events, &source_projections),
        )
        .unwrap();
    orchestrator
        .register_ready(
            record("chamber.business.target.1", vec![]),
            control(
                "chamber.business.target.1",
                &events,
                &predecessor_projections,
            ),
        )
        .unwrap();
    bind_local(
        &mut orchestrator,
        "route-member.business.target.1",
        "chamber.business.target.1",
        ChamberLane::Business,
    );
    orchestrator
        .set_target_route(
            "task.calculate-total",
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

    orchestrator
        .replace_chamber(
            "chamber.business.target.1",
            record("chamber.business.target.2", vec![]),
            control("chamber.business.target.2", &events, &successor_projections),
        )
        .unwrap();

    let routed_projection_revision = source_projections
        .borrow()
        .iter()
        .find(|projection| {
            projection
                .routes_by_target
                .get("task.calculate-total")
                .is_some_and(|route| {
                    route.candidate_route_member_keys
                        == ["route-member.business.target.1"]
                })
        })
        .unwrap()
        .projection_revision;
    let events = events.borrow();
    let successor_route_apply = events
        .iter()
        .position(|event| {
            event
                == &format!(
                    "apply:chamber.business.source.1:{routed_projection_revision}"
                )
        })
        .unwrap();
    let predecessor_drain = events
        .iter()
        .position(|event| event == "drain:chamber.business.target.1")
        .unwrap();
    let predecessor_stop = events
        .iter()
        .position(|event| event == "stop:chamber.business.target.1")
        .unwrap();
    assert!(successor_route_apply < predecessor_drain);
    assert!(predecessor_drain < predecessor_stop);

    let source_projection = source_projections.borrow().last().unwrap().clone();
    let route = &source_projection.routes_by_target["task.calculate-total"];
    assert_eq!(route.route_epoch, 2);
    assert_eq!(
        route.candidate_route_member_keys,
        ["route-member.business.target.1"]
    );
    assert_eq!(
        orchestrator.authority().chambers()["chamber.business.target.1"].state,
        ChamberServiceState::Stopped
    );
    assert!(orchestrator
        .authority()
        .is_execution_eligible("chamber.business.target.2"));
    orchestrator
        .authority()
        .validate_target_selection(
            "cell-generation.local.control.0001",
            "chamber.business.source.1",
            source_projection.projection_revision,
            "task.calculate-total",
            2,
            "route-member.business.target.1",
        )
        .unwrap();
}

#[test]
fn route_transport_forwards_only_the_validated_selection_and_marks_signals_no_forward() {
    let events = Rc::new(RefCell::new(Vec::new()));
    let source_projections = Rc::new(RefCell::new(Vec::new()));
    let target_projections = Rc::new(RefCell::new(Vec::new()));
    let audit_projections = Rc::new(RefCell::new(Vec::new()));
    let authority = HostMetaAuthority::new(generation()).unwrap();
    let mut orchestrator = CellOrchestrator::new(
        authority,
        Box::new(DisconnectedPeerTransport),
        Arc::new(AcceptEvidence),
    );

    let mut source = record("chamber.business.source.1", vec!["task.calculate-total"]);
    source.declared_signal_keys = vec!["business.order.created".to_owned()];
    orchestrator
        .register_ready(
            source,
            control("chamber.business.source.1", &events, &source_projections),
        )
        .unwrap();
    orchestrator
        .register_ready(
            record("chamber.business.target.1", vec![]),
            control("chamber.business.target.1", &events, &target_projections),
        )
        .unwrap();
    bind_local(
        &mut orchestrator,
        "route-member.business.target.1",
        "chamber.business.target.1",
        ChamberLane::Business,
    );
    let mut audit = record("chamber.meta.audit.1", vec![]);
    audit.lane = ChamberLane::MetaSupport;
    orchestrator
        .register_ready(
            audit,
            control("chamber.meta.audit.1", &events, &audit_projections),
        )
        .unwrap();
    bind_local(
        &mut orchestrator,
        "route-member.meta.audit.1",
        "chamber.meta.audit.1",
        ChamberLane::MetaSupport,
    );
    orchestrator
        .set_target_route(
            "task.calculate-total",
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
    orchestrator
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
    let projection = source_projections.borrow().last().unwrap().clone();
    let delegation = RouteDelegationRequest {
        cell_generation_key: generation().cell_generation_key,
        source_chamber_key: "chamber.business.source.1".to_owned(),
        source_image_epoch: 1,
        projection_revision: projection.projection_revision,
        target_key: "task.calculate-total".to_owned(),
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
    let outcome =
        RouteTransportBroker::delegate_route(&mut orchestrator, &delegation).unwrap();
    assert_eq!(outcome.outcome, DelegationOutcomeKind::Fulfilled);

    let signal = RouteSignalRequest {
        cell_generation_key: generation().cell_generation_key,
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
    let outcome =
        RouteTransportBroker::forward_signal(&mut orchestrator, &signal).unwrap();
    assert!(outcome.accepted);
    assert!(events
        .borrow()
        .contains(&"delegate:chamber.business.target.1:task.calculate-total".to_owned()));
    assert!(events
        .borrow()
        .contains(&"signal:chamber.meta.audit.1:business.order.created:true".to_owned()));
}

#[test]
fn distribution_custody_failure_prevents_local_target_affect() {
    let events = Rc::new(RefCell::new(Vec::new()));
    let source_projections = Rc::new(RefCell::new(Vec::new()));
    let target_projections = Rc::new(RefCell::new(Vec::new()));
    let mut orchestrator = CellOrchestrator::new(
        HostMetaAuthority::new(generation()).unwrap(),
        Box::new(DisconnectedPeerTransport),
        Arc::new(RejectEvidence),
    );
    orchestrator
        .register_ready(
            record("chamber.business.source.1", vec!["task.calculate-total"]),
            control("chamber.business.source.1", &events, &source_projections),
        )
        .unwrap();
    orchestrator
        .register_ready(
            record("chamber.business.target.1", vec![]),
            control("chamber.business.target.1", &events, &target_projections),
        )
        .unwrap();
    bind_local(
        &mut orchestrator,
        "route-member.business.target.1",
        "chamber.business.target.1",
        ChamberLane::Business,
    );
    orchestrator
        .set_target_route(
            "task.calculate-total",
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
    let projection = source_projections.borrow().last().unwrap().clone();
    let request = RouteDelegationRequest {
        cell_generation_key: generation().cell_generation_key,
        source_chamber_key: "chamber.business.source.1".to_owned(),
        source_image_epoch: 1,
        projection_revision: projection.projection_revision,
        target_key: "task.calculate-total".to_owned(),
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
        idempotency_key: "idempotency.custody.1".to_owned(),
        deadline_unix_ms: 4_000_000_000_000,
        maximum_result_bytes: 1_048_576,
    };

    let error =
        RouteTransportBroker::delegate_route(&mut orchestrator, &request).unwrap_err();

    assert_eq!(
        error.code,
        cadenza_chamber::ChamberFailureCode::HostUnavailable
    );
    assert!(!events
        .borrow()
        .iter()
        .any(|event| event.starts_with("delegate:")));
}

#[test]
fn route_transport_dispatches_remote_members_without_local_chamber_aliases() {
    let events = Rc::new(RefCell::new(Vec::new()));
    let source_projections = Rc::new(RefCell::new(Vec::new()));
    let authority = HostMetaAuthority::new(generation()).unwrap();
    let mut orchestrator = CellOrchestrator::new(
        authority,
        Box::new(RecordingPeerTransport {
            events: Rc::clone(&events),
        }),
        Arc::new(AcceptEvidence),
    );
    orchestrator
        .register_ready(
            record("chamber.business.source.1", vec!["task.calculate-total"]),
            control("chamber.business.source.1", &events, &source_projections),
        )
        .unwrap();
    orchestrator
        .bind_route_member(RouteMemberBinding {
            route_member_key: "route-member.remote.target.1".to_owned(),
            unit_key: "unit.remote.test".to_owned(),
            unit_definition_revision: 1,
            replica_key: "replica.remote.test.0001".to_owned(),
            target_cell_key: "cell.remote.standard.1".to_owned(),
            target_cell_generation_key: "cell-generation.remote.standard.0001".to_owned(),
            target_slice_key: "slice.remote.test".to_owned(),
            target_chamber_key: "chamber.remote.target.1".to_owned(),
            target_image_digest: format!("sha256:{}", "9".repeat(64)),
            target_image_epoch: 1,
            assignment_epoch: 1,
            responsibility_kind: "task".to_owned(),
            responsibility_key: "task.calculate-total".to_owned(),
            lane: ChamberLane::Business,
            valid_until_unix_ms: 4_000_000_000_000,
        })
        .unwrap();
    orchestrator
        .set_target_route(
            "task.calculate-total",
            DirectRouteGroup {
                route_group_key: "route.target.calculate-total".to_owned(),
                candidate_route_member_keys: vec![
                    "route-member.remote.target.1".to_owned()
                ],
                selection: RouteSelection::SingleFixed,
                route_epoch: 1,
            },
        )
        .unwrap();
    let projection = source_projections.borrow().last().unwrap().clone();
    let request = RouteDelegationRequest {
        cell_generation_key: generation().cell_generation_key,
        source_chamber_key: "chamber.business.source.1".to_owned(),
        source_image_epoch: 1,
        projection_revision: projection.projection_revision,
        target_key: "task.calculate-total".to_owned(),
        route_group_key: "route.target.calculate-total".to_owned(),
        route_epoch: 1,
        selected_route_member_key: "route-member.remote.target.1".to_owned(),
        context: json!({"order": 1}),
        initiating_subject: "subject.test".to_owned(),
        runtime_principal: "principal.test".to_owned(),
        trace_key: "trace.10000000-0000-4000-8000-000000000001".to_owned(),
        source_graph_execution_key:
            "graph-execution.10000000-0000-4000-8000-000000000002".to_owned(),
        source_effect_key: "task-execution.10000000-0000-4000-8000-000000000003"
            .to_owned(),
        source_inquiry_key: None,
        idempotency_key: "idempotency.remote.1".to_owned(),
        deadline_unix_ms: 4_000_000_000_000,
        maximum_result_bytes: 1_048_576,
    };

    let outcome =
        RouteTransportBroker::delegate_route(&mut orchestrator, &request).unwrap();

    assert_eq!(outcome.outcome, DelegationOutcomeKind::Fulfilled);
    assert!(events.borrow().contains(
        &"peer-delegate:cell.remote.standard.1:chamber.remote.target.1:task.calculate-total"
            .to_owned()
    ));
}

#[test]
fn authority_refresh_groups_target_replicas_and_separates_signal_slices() {
    let events = Rc::new(RefCell::new(Vec::new()));
    let source_projections = Rc::new(RefCell::new(Vec::new()));
    let authority = HostMetaAuthority::new(generation()).unwrap();
    let mut orchestrator = CellOrchestrator::new(
        authority,
        Box::new(DisconnectedPeerTransport),
        Arc::new(AcceptEvidence),
    );
    let mut source = record("chamber.business.source.1", vec!["task.calculate-total"]);
    source.declared_signal_keys = vec!["business.order.created".to_owned()];
    orchestrator
        .register_ready(
            source,
            control("chamber.business.source.1", &events, &source_projections),
        )
        .unwrap();
    let first_target = remote_member(
        "replica.remote.business.0001",
        "slice.business.target",
        ChamberLane::Business,
        "task",
        "task.calculate-total",
    );
    let mut second_target = remote_member(
        "replica.remote.business.0002",
        "slice.business.target",
        ChamberLane::Business,
        "task",
        "task.calculate-total",
    );
    second_target.cell_key = "cell.remote.standard.2".to_owned();
    second_target.cell_generation_key = "cell-generation.remote.standard.0002".to_owned();
    let reader = RouteAuthority {
        members: vec![
            first_target,
            second_target,
            remote_member(
                "replica.remote.audit.0001",
                "slice.meta.audit",
                ChamberLane::MetaSupport,
                "signal",
                "business.order.created",
            ),
            remote_member(
                "replica.remote.metrics.0001",
                "slice.meta.metrics",
                ChamberLane::MetaSupport,
                "signal",
                "business.order.created",
            ),
        ],
    };

    orchestrator
        .refresh_target_route(
            &reader,
            "task.calculate-total",
            "route.target.calculate-total",
            RouteSelection::RoundRobin,
            1,
        )
        .unwrap();
    orchestrator
        .refresh_signal_routes(
            &reader,
            "business.order.created",
            "route.signal.order-created",
            RouteSelection::SingleFixed,
            1,
        )
        .unwrap();

    let projection = source_projections.borrow().last().unwrap().clone();
    assert_eq!(
        projection.routes_by_target["task.calculate-total"]
            .candidate_route_member_keys
            .len(),
        2
    );
    assert_eq!(
        projection.routes_by_signal["business.order.created"].len(),
        2
    );
    assert_ne!(
        projection.routes_by_signal["business.order.created"][0].route_group_key,
        projection.routes_by_signal["business.order.created"][1].route_group_key
    );
    let candidates = projection.routes_by_target["task.calculate-total"]
        .candidate_route_member_keys
        .clone();
    let mut resolved = candidates
        .iter()
        .map(|candidate| {
            orchestrator
                .authority()
                .validate_target_selection(
                    "cell-generation.local.control.0001",
                    "chamber.business.source.1",
                    projection.projection_revision,
                    "task.calculate-total",
                    1,
                    candidate,
                )
                .unwrap()
        })
        .map(|decision| {
            (
                decision.replica_key,
                decision.target_cell_key,
                decision.target_chamber_key,
            )
        })
        .collect::<Vec<_>>();
    resolved.sort();
    assert_eq!(
        resolved
            .iter()
            .map(|(replica, cell, _)| (replica.as_str(), cell.as_str()))
            .collect::<Vec<_>>(),
        [
            ("replica.remote.business.0001", "cell.remote.standard.1"),
            ("replica.remote.business.0002", "cell.remote.standard.2"),
        ]
    );
    assert_ne!(resolved[0].2, resolved[1].2);

    orchestrator
        .set_target_route(
            "task.calculate-total",
            DirectRouteGroup {
                route_group_key: "route.target.calculate-total".to_owned(),
                candidate_route_member_keys: vec![candidates[0].clone()],
                selection: RouteSelection::SingleFixed,
                route_epoch: 2,
            },
        )
        .unwrap();
    let replacement = source_projections.borrow().last().unwrap().clone();
    assert!(matches!(
        orchestrator.authority().validate_target_selection(
            "cell-generation.local.control.0001",
            "chamber.business.source.1",
            replacement.projection_revision,
            "task.calculate-total",
            2,
            &candidates[1],
        ),
        Err(RouteRejection::StaleRoute)
    ));
}

#[test]
fn actor_persistence_facade_forwards_exact_operations_and_fences_cell_generation() {
    let operations = Rc::new(RefCell::new(Vec::new()));
    let actor_evidence = Arc::new(RecordingActorEvidence::default());
    let mut orchestrator = CellOrchestrator::new(
        HostMetaAuthority::new(generation()).unwrap(),
        Box::new(DisconnectedPeerTransport),
        Arc::new(AcceptEvidence),
    );
    orchestrator.install_actor_state_persistence(Box::new(RecordingActorPersistence {
        operations: Rc::clone(&operations),
    }));
    orchestrator.install_actor_lifecycle_evidence_sink(actor_evidence.clone());
    let authority = actor_residency_grant();
    let hydration = ActorStateHydrationRequest {
        contract: "cadenza.actor-state-hydration-request".to_owned(),
        version: "1.0.0".to_owned(),
        authority: authority.clone(),
        execution: actor_execution_ancestry(),
        requested_at_unix_ms: 10_000,
    };
    let hydrated =
        RouteTransportBroker::hydrate_actor(&mut orchestrator, &hydration).unwrap();
    assert_eq!(hydrated.state_status, ActorStateStatus::Absent);

    let commit = ActorMutationCommitRequest {
        contract: "cadenza.actor-mutation-commit-request".to_owned(),
        version: "1.0.0".to_owned(),
        actor_mutation_key: "actor-mutation.test.0001".to_owned(),
        authority: authority.clone(),
        execution: actor_execution_ancestry(),
        expected_state_version: 0,
        next_state: json!({"count": 1}),
        next_state_digest: format!("sha256:{}", "b".repeat(64)),
        result: json!({"count": 1}),
        result_digest: format!("sha256:{}", "c".repeat(64)),
        requested_at_unix_ms: 10_001,
    };
    let committed =
        RouteTransportBroker::commit_actor_mutation(&mut orchestrator, &commit).unwrap();
    assert_eq!(committed.committed_state_version, 1);

    let outcome = ActorMutationOutcomeRequest {
        contract: "cadenza.actor-mutation-outcome-request".to_owned(),
        version: "1.0.0".to_owned(),
        actor_mutation_key: commit.actor_mutation_key.clone(),
        authority: authority.clone(),
        execution: actor_execution_ancestry(),
        requested_at_unix_ms: 10_002,
    };
    let resolved =
        RouteTransportBroker::resolve_actor_mutation(&mut orchestrator, &outcome)
            .unwrap();
    assert_eq!(resolved.status, ActorMutationStatus::NotFound);
    assert_eq!(*operations.borrow(), ["hydrate", "commit", "outcome"]);
    let evidence = actor_evidence.evidence.lock().unwrap();
    assert_eq!(
        evidence
            .iter()
            .map(|item| item.event_type.as_str())
            .collect::<Vec<_>>(),
        [
            "hydration_succeeded",
            "commit_accepted",
            "commit_outcome_not_found"
        ]
    );
    let encoded = serde_json::to_string(&*evidence).unwrap();
    assert!(!encoded.contains("counter.default"));
    assert!(!encoded.contains("next_state"));
    assert!(!encoded.contains("durable_state"));
    assert!(!encoded.contains("result\""));
    drop(evidence);

    let mut foreign = hydration;
    foreign.authority.owner_cell_generation_key =
        "cell-generation.local.control.0002".to_owned();
    let error =
        RouteTransportBroker::hydrate_actor(&mut orchestrator, &foreign).unwrap_err();
    assert_eq!(error.code, ChamberFailureCode::AuthorityStale);
    assert_eq!(*operations.borrow(), ["hydrate", "commit", "outcome"]);
}

#[test]
fn actor_persistence_outage_distinguishes_uncertain_commits_in_evidence() {
    let actor_evidence = Arc::new(RecordingActorEvidence::default());
    let mut orchestrator = CellOrchestrator::new(
        HostMetaAuthority::new(generation()).unwrap(),
        Box::new(DisconnectedPeerTransport),
        Arc::new(AcceptEvidence),
    );
    orchestrator.install_actor_lifecycle_evidence_sink(actor_evidence.clone());
    let authority = actor_residency_grant();
    let execution = actor_execution_ancestry();
    let hydration = ActorStateHydrationRequest {
        contract: "cadenza.actor-state-hydration-request".to_owned(),
        version: "1.0.0".to_owned(),
        authority: authority.clone(),
        execution: execution.clone(),
        requested_at_unix_ms: 10_000,
    };
    let hydration_error =
        RouteTransportBroker::hydrate_actor(&mut orchestrator, &hydration).unwrap_err();
    assert_eq!(hydration_error.code, ChamberFailureCode::HostUnavailable);

    let commit = ActorMutationCommitRequest {
        contract: "cadenza.actor-mutation-commit-request".to_owned(),
        version: "1.0.0".to_owned(),
        actor_mutation_key: "actor-mutation.test.outage.0001".to_owned(),
        authority: authority.clone(),
        execution: execution.clone(),
        expected_state_version: 0,
        next_state: json!({"count": 1}),
        next_state_digest: format!("sha256:{}", "b".repeat(64)),
        result: json!({"count": 1}),
        result_digest: format!("sha256:{}", "c".repeat(64)),
        requested_at_unix_ms: 10_001,
    };
    let commit_error =
        RouteTransportBroker::commit_actor_mutation(&mut orchestrator, &commit)
            .unwrap_err();
    assert_eq!(commit_error.code, ChamberFailureCode::HostUnavailable);

    let outcome = ActorMutationOutcomeRequest {
        contract: "cadenza.actor-mutation-outcome-request".to_owned(),
        version: "1.0.0".to_owned(),
        actor_mutation_key: commit.actor_mutation_key,
        authority,
        execution,
        requested_at_unix_ms: 10_002,
    };
    let outcome_error =
        RouteTransportBroker::resolve_actor_mutation(&mut orchestrator, &outcome)
            .unwrap_err();
    assert_eq!(outcome_error.code, ChamberFailureCode::HostUnavailable);

    let evidence = actor_evidence.evidence.lock().unwrap();
    assert_eq!(
        evidence
            .iter()
            .map(|item| (item.event_type.as_str(), item.failure_class.as_deref()))
            .collect::<Vec<_>>(),
        [
            ("hydration_failed", Some("unavailable")),
            ("commit_failed", Some("uncertain_commit")),
            ("commit_outcome_failed", Some("unavailable")),
        ]
    );
}

#[derive(Default)]
struct RecordingActorEvidence {
    evidence: Mutex<Vec<ActorLifecycleEvidence>>,
}

struct RecordingActorDrain {
    requests: Rc<RefCell<Vec<ActorAssignmentRelinquishRequest>>>,
}

impl ActorOwnerResolver for RecordingActorDrain {
    fn resolve_owner(
        &self,
        _request: &ActorOwnerResolutionRequest,
    ) -> Result<ActorAssignment, CellError> {
        unreachable!("drain proof does not resolve an actor owner")
    }

    fn relinquish_owner_assignments(
        &self,
        request: &ActorAssignmentRelinquishRequest,
    ) -> Result<ActorAssignmentRelinquishResult, CellError> {
        self.requests.borrow_mut().push(request.clone());
        Ok(ActorAssignmentRelinquishResult {
            contract: "cadenza.actor-assignment-relinquish-result".to_owned(),
            version: "1.0.0".to_owned(),
            environment_key: request.environment_key.clone(),
            owner_cell_key: request.owner_cell_key.clone(),
            owner_cell_generation_key: request.owner_cell_generation_key.clone(),
            owner_chamber_key: request.owner_chamber_key.clone(),
            owner_image_digest: request.owner_image_digest.clone(),
            owner_image_epoch: request.owner_image_epoch,
            relinquished_assignment_count: 3,
            relinquished_at_unix_ms: request.requested_at_unix_ms,
        })
    }
}

#[test]
fn chamber_drain_requires_actor_relinquishment_and_records_aggregate_evidence() {
    let events = Rc::new(RefCell::new(Vec::new()));
    let projections = Rc::new(RefCell::new(Vec::new()));
    let requests = Rc::new(RefCell::new(Vec::new()));
    let evidence = Arc::new(RecordingActorEvidence::default());
    let mut orchestrator = CellOrchestrator::new(
        HostMetaAuthority::new(generation()).unwrap(),
        Box::new(DisconnectedPeerTransport),
        Arc::new(AcceptEvidence),
    );
    orchestrator
        .install_actor_owner_resolver(Box::new(RecordingActorDrain {
            requests: Rc::clone(&requests),
        }))
        .unwrap();
    orchestrator.install_actor_lifecycle_evidence_sink(evidence.clone());
    orchestrator
        .register_ready(
            record("chamber.business.actor.1", vec![]),
            control("chamber.business.actor.1", &events, &projections),
        )
        .unwrap();

    orchestrator
        .drain_chamber("chamber.business.actor.1")
        .unwrap();
    orchestrator
        .stop_chamber("chamber.business.actor.1")
        .unwrap();

    assert_eq!(requests.borrow().len(), 1);
    assert_eq!(
        requests.borrow()[0].owner_chamber_key,
        "chamber.business.actor.1"
    );
    let evidence = evidence.evidence.lock().unwrap();
    assert_eq!(evidence.len(), 1);
    assert_eq!(evidence[0].event_type, "assignment_relinquished");
    assert_eq!(evidence[0].affected_assignment_count, Some(3));
    assert!(evidence[0].actor_object_key.is_none());
    assert!(evidence[0].actor_state_key_digest.is_none());
}

impl ActorLifecycleEvidenceSink for RecordingActorEvidence {
    fn append_actor_lifecycle_evidence(
        &self,
        evidence: &ActorLifecycleEvidence,
    ) -> Result<(), CellError> {
        evidence.validate()?;
        self.evidence.lock().unwrap().push(evidence.clone());
        Ok(())
    }
}

fn actor_execution_ancestry() -> ActorExecutionAncestry {
    ActorExecutionAncestry {
        trace_key: "trace.10000000-0000-4000-8000-000000000001".to_owned(),
        graph_execution_key: "graph-execution.10000000-0000-4000-8000-000000000002"
            .to_owned(),
        task_execution_key: "task-execution.10000000-0000-4000-8000-000000000003"
            .to_owned(),
    }
}

fn control(
    chamber_key: &str,
    events: &Rc<RefCell<Vec<String>>>,
    projections: &Rc<RefCell<Vec<ChamberAuthorityProjection>>>,
) -> Box<dyn ChamberControl> {
    Box::new(RecordingControl {
        chamber_key: chamber_key.to_owned(),
        events: Rc::clone(events),
        projections: Rc::clone(projections),
    })
}

fn bind_local(
    orchestrator: &mut CellOrchestrator,
    route_member_key: &str,
    chamber_key: &str,
    lane: ChamberLane,
) {
    orchestrator
        .bind_route_member(RouteMemberBinding {
            route_member_key: route_member_key.to_owned(),
            unit_key: "unit.local.test".to_owned(),
            unit_definition_revision: 1,
            replica_key: "replica.local.test.0001".to_owned(),
            target_cell_key: generation().cell_key,
            target_cell_generation_key: generation().cell_generation_key,
            target_slice_key: "slice.local.test".to_owned(),
            target_chamber_key: chamber_key.to_owned(),
            target_image_digest: format!("sha256:{}", "1".repeat(64)),
            target_image_epoch: 1,
            assignment_epoch: 1,
            responsibility_kind: if lane == ChamberLane::MetaSupport {
                "signal".to_owned()
            } else {
                "task".to_owned()
            },
            responsibility_key: if lane == ChamberLane::MetaSupport {
                "business.order.created".to_owned()
            } else {
                "task.calculate-total".to_owned()
            },
            lane,
            valid_until_unix_ms: 4_000_000_000_000,
        })
        .unwrap();
}

fn generation() -> CellGenerationIdentity {
    CellGenerationIdentity {
        environment_key: "environment.local.primary".to_owned(),
        cell_key: "cell.local.control.1".to_owned(),
        cell_generation_key: "cell-generation.local.control.0001".to_owned(),
    }
}

fn actor_residency_grant() -> ActorResidencyGrant {
    ActorResidencyGrant {
        contract: "cadenza.actor-residency-grant".to_owned(),
        version: "1.0.0".to_owned(),
        environment_key: generation().environment_key,
        actor_object_key: "actor.counter".to_owned(),
        actor_state_key_digest: format!("sha256:{}", "a".repeat(64)),
        assignment_key: "actor-assignment.counter.0001".to_owned(),
        actor_assignment_epoch: 1,
        placement_unit_key: "unit.actor.counter".to_owned(),
        unit_definition_revision: 1,
        owner_replica_key: "replica.actor.counter.0001".to_owned(),
        owner_replica_assignment_epoch: 1,
        owner_cell_key: generation().cell_key,
        owner_cell_generation_key: generation().cell_generation_key,
        owner_slice_key: "slice.actor.counter".to_owned(),
        owner_chamber_key: "chamber.actor.counter.0001".to_owned(),
        owner_image_digest: format!("sha256:{}", "1".repeat(64)),
        owner_image_epoch: 1,
        valid_until_unix_ms: 4_000_000_000_000,
    }
}

fn record(chamber_key: &str, declared_target_keys: Vec<&str>) -> ChamberRecord {
    ChamberRecord {
        chamber_key: chamber_key.to_owned(),
        replica_key: format!("replica.{chamber_key}"),
        source_slice_key: format!("slice.{chamber_key}"),
        lane: ChamberLane::Business,
        image_revision: 1,
        image_epoch: 1,
        image_digest: format!("sha256:{}", "1".repeat(64)),
        state: ChamberServiceState::Starting,
        support_slice_keys: vec![],
        declared_signal_keys: vec![],
        observed_signal_keys: vec![],
        declared_target_keys: declared_target_keys
            .into_iter()
            .map(str::to_owned)
            .collect(),
    }
}

fn host_stem_signal() -> SignalRequest {
    SignalRequest {
        ingress_key: "trace.10000000-0000-4000-8000-000000000001".to_owned(),
        signal: "cadenza.reconciliation.safety_tick".to_owned(),
        context: json!({
            "contract": "cadenza.reconciliation-trigger",
            "version": "0.1.0",
            "trigger_kind": "safety_tick",
            "wake_key": "trace.10000000-0000-4000-8000-000000000001",
            "lease_epoch": 1,
        }),
        initiating_subject: "actor.cadenza.reconciliation-stem".to_owned(),
        runtime_principal: "actor.cadenza.reconciliation-runtime".to_owned(),
        trace_key: "trace.10000000-0000-4000-8000-000000000001".to_owned(),
        creates_trace: true,
        source_graph_execution_key: None,
        source_effect_key: None,
        source_signal_emission_key: None,
        distribution_execution_key: None,
        transport_attempt_key: None,
        idempotency_key: "trace.10000000-0000-4000-8000-000000000001".to_owned(),
        deadline_unix_ms: 4_000_000_000_000,
    }
}

fn remote_member(
    replica_key: &str,
    slice_key: &str,
    lane: ChamberLane,
    responsibility_kind: &str,
    responsibility_key: &str,
) -> RouteMember {
    RouteMember {
        route_member_key: format!(
            "route-member.{replica_key}.{slice_key}.{responsibility_kind}.{responsibility_key}"
        ),
        unit_key: "unit.remote.test".to_owned(),
        unit_definition_revision: 1,
        replica_key: replica_key.to_owned(),
        assignment_epoch: 1,
        cell_key: "cell.remote.standard.1".to_owned(),
        cell_generation_key: "cell-generation.remote.standard.0001".to_owned(),
        slice_key: slice_key.to_owned(),
        lane,
        member_chamber_key: format!("chamber.{replica_key}.{slice_key}"),
        image_digest: format!("sha256:{}", "8".repeat(64)),
        image_epoch: 1,
        responsibility_kind: responsibility_kind.to_owned(),
        responsibility_key: responsibility_key.to_owned(),
        route_epoch: 1,
        valid_until_unix_ms: 4_000_000_000_000,
    }
}

fn test_unavailable() -> CellError {
    CellError::new(
        CellFailureCode::ProviderUnavailable,
        "test authority unavailable",
    )
}
