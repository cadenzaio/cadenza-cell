use std::collections::BTreeMap;
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use cadenza_cell::{
    CellError, CellFailureCode, CellGenerationIdentity, CellTransportIdentity,
    DistributionAuthorityReader, DistributionCell, PeerCertificate, PeerExecutionHandler,
    PeerRouteTransport, PeerTransportEvidence, PeerTransportEvidenceSink,
    ReplicaDistributionProjection, RouteDecision, RouteMember, RuntimeSliceProjection,
    TlsPeerRouteTransport, TlsPeerServer,
};
use cadenza_chamber::{
    ActorEndpointAccess, ActorOwnerDelegationRequest, ActorResidencyGrant, ChamberLane,
    DelegationOutcome, DelegationOutcomeKind, DelegationRequest,
    GeneratedActorOwnerEndpoint, RouteDelegationRequest, RouteSignalRequest,
    SignalOutcome,
};
use rcgen::{CertificateParams, KeyPair, PKCS_ED25519};
use serde_json::json;

const DISTRIBUTION_KEY: &str =
    "distribution-execution.10000000-0000-4000-8000-000000000010";

#[derive(Default)]
struct TestAuthority {
    cells: Mutex<BTreeMap<String, DistributionCell>>,
    current_generations: Mutex<BTreeMap<String, String>>,
    generation_check_budget: Mutex<Option<usize>>,
    routes: Mutex<Vec<RouteMember>>,
}

impl TestAuthority {
    fn authorize_generation(&self, identity: &CellTransportIdentity) {
        self.current_generations.lock().unwrap().insert(
            identity.generation.cell_key.clone(),
            identity.generation.cell_generation_key.clone(),
        );
    }
}

#[derive(Default)]
struct RecordingEvidence {
    records: Mutex<Vec<PeerTransportEvidence>>,
}

impl PeerTransportEvidenceSink for RecordingEvidence {
    fn append_peer_transport_evidence(
        &self,
        evidence: &PeerTransportEvidence,
    ) -> Result<(), CellError> {
        self.records.lock().unwrap().push(evidence.clone());
        Ok(())
    }
}

fn recording_evidence() -> Arc<dyn PeerTransportEvidenceSink> {
    Arc::new(RecordingEvidence::default())
}

struct RejectingEvidence;

impl PeerTransportEvidenceSink for RejectingEvidence {
    fn append_peer_transport_evidence(
        &self,
        _evidence: &PeerTransportEvidence,
    ) -> Result<(), CellError> {
        Err(CellError::new(
            CellFailureCode::ProviderUnavailable,
            "evidence sink rejected append",
        ))
    }
}

impl DistributionAuthorityReader for TestAuthority {
    fn read_cell(
        &self,
        environment_key: &str,
        cell_key: &str,
    ) -> Result<DistributionCell, CellError> {
        self.cells
            .lock()
            .unwrap()
            .get(cell_key)
            .filter(|cell| cell.environment_key == environment_key)
            .cloned()
            .ok_or_else(unavailable)
    }

    fn cell_generation_is_current_ready(
        &self,
        environment_key: &str,
        cell_key: &str,
        cell_generation_key: &str,
        _at_unix_ms: u64,
    ) -> Result<bool, CellError> {
        if let Some(remaining) = self.generation_check_budget.lock().unwrap().as_mut() {
            if *remaining == 0 {
                return Ok(false);
            }
            *remaining -= 1;
        }
        Ok(environment_key == "environment.local.primary"
            && self
                .current_generations
                .lock()
                .unwrap()
                .get(cell_key)
                .is_some_and(|current| current == cell_generation_key))
    }

    fn read_runtime_slice(
        &self,
        _environment_key: &str,
        _slice_key: &str,
    ) -> Result<RuntimeSliceProjection, CellError> {
        Err(unavailable())
    }

    fn read_replica_projection(
        &self,
        _environment_key: &str,
        _replica_key: &str,
    ) -> Result<ReplicaDistributionProjection, CellError> {
        Err(unavailable())
    }

    fn read_route_members(
        &self,
        _environment_key: &str,
        responsibility_kind: &str,
        responsibility_key: &str,
        route_epoch: u64,
    ) -> Result<Vec<RouteMember>, CellError> {
        Ok(self
            .routes
            .lock()
            .unwrap()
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

struct RecordingHandler;

impl PeerExecutionHandler for RecordingHandler {
    fn execute_peer_delegation(
        &mut self,
        _decision: &RouteDecision,
        request: &RouteDelegationRequest,
        _distribution_execution_key: &str,
        _transport_attempt_key: &str,
    ) -> DelegationOutcome {
        DelegationOutcome {
            outcome: DelegationOutcomeKind::Fulfilled,
            execution_started: true,
            result: Some(request.context.clone()),
            failure: None,
        }
    }

    fn execute_peer_signal(
        &mut self,
        _decision: &RouteDecision,
        _request: &RouteSignalRequest,
        _distribution_execution_key: &str,
        _transport_attempt_key: &str,
    ) -> SignalOutcome {
        SignalOutcome {
            accepted: true,
            execution_started: true,
            failure: None,
        }
    }

    fn execute_peer_actor(
        &mut self,
        _decision: &RouteDecision,
        request: &ActorOwnerDelegationRequest,
        _distribution_execution_key: &str,
        _transport_attempt_key: &str,
    ) -> DelegationOutcome {
        DelegationOutcome {
            outcome: DelegationOutcomeKind::Fulfilled,
            execution_started: true,
            result: Some(request.delegation.context.clone()),
            failure: None,
        }
    }
}

#[derive(Default)]
struct CountingHandler {
    delegations: usize,
}

impl PeerExecutionHandler for CountingHandler {
    fn execute_peer_delegation(
        &mut self,
        _decision: &RouteDecision,
        request: &RouteDelegationRequest,
        _distribution_execution_key: &str,
        _transport_attempt_key: &str,
    ) -> DelegationOutcome {
        self.delegations += 1;
        DelegationOutcome {
            outcome: DelegationOutcomeKind::Fulfilled,
            execution_started: true,
            result: Some(request.context.clone()),
            failure: None,
        }
    }

    fn execute_peer_signal(
        &mut self,
        _decision: &RouteDecision,
        _request: &RouteSignalRequest,
        _distribution_execution_key: &str,
        _transport_attempt_key: &str,
    ) -> SignalOutcome {
        unreachable!()
    }
}

struct PanickingHandler;

impl PeerExecutionHandler for PanickingHandler {
    fn execute_peer_delegation(
        &mut self,
        _decision: &RouteDecision,
        _request: &RouteDelegationRequest,
        _distribution_execution_key: &str,
        _transport_attempt_key: &str,
    ) -> DelegationOutcome {
        panic!("simulated target loss after proceed")
    }

    fn execute_peer_signal(
        &mut self,
        _decision: &RouteDecision,
        _request: &RouteSignalRequest,
        _distribution_execution_key: &str,
        _transport_attempt_key: &str,
    ) -> SignalOutcome {
        panic!("simulated target loss after proceed")
    }
}

struct OversizedResultHandler;

impl PeerExecutionHandler for OversizedResultHandler {
    fn execute_peer_delegation(
        &mut self,
        _decision: &RouteDecision,
        _request: &RouteDelegationRequest,
        _distribution_execution_key: &str,
        _transport_attempt_key: &str,
    ) -> DelegationOutcome {
        DelegationOutcome {
            outcome: DelegationOutcomeKind::Fulfilled,
            execution_started: true,
            result: Some(json!({"result": "too-large"})),
            failure: None,
        }
    }

    fn execute_peer_signal(
        &mut self,
        _decision: &RouteDecision,
        _request: &RouteSignalRequest,
        _distribution_execution_key: &str,
        _transport_attempt_key: &str,
    ) -> SignalOutcome {
        unreachable!()
    }
}

#[test]
fn tls_peer_delegation_binds_generation_route_authority_and_result() {
    let source = transport_identity("source");
    let target = transport_identity("target");
    let source_peer = peer(&source);
    let actor_source_peer = source_peer.clone();
    let target_peer = peer(&target);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = listener.local_addr().unwrap().to_string();
    let authority = Arc::new(TestAuthority::default());
    authority.authorize_generation(&source);
    authority.authorize_generation(&target);
    authority.cells.lock().unwrap().extend([
        enrolled_cell(&source, "127.0.0.1:41001"),
        enrolled_cell(&target, &endpoint),
    ]);
    let decision = route_decision(&target);
    authority
        .routes
        .lock()
        .unwrap()
        .push(route_member(&decision));
    let evidence = Arc::new(RecordingEvidence::default());
    let delegation_server_evidence: Arc<dyn PeerTransportEvidenceSink> = evidence.clone();

    let server_authority = Arc::clone(&authority);
    let server_identity = Arc::clone(&target);
    let delegation_source_peer = source_peer.clone();
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut server = TlsPeerServer::new(
            server_identity,
            server_authority,
            vec![delegation_source_peer],
            delegation_server_evidence,
        )
        .unwrap();
        server
            .serve_connection(stream, &mut RecordingHandler)
            .unwrap();
    });
    let mut client = TlsPeerRouteTransport::new(
        Arc::clone(&source),
        Arc::clone(&authority),
        vec![target_peer],
        evidence.clone(),
    )
    .unwrap();
    let request = RouteDelegationRequest {
        cell_generation_key: source.generation.cell_generation_key.clone(),
        source_chamber_key: "chamber.business.source.1".to_owned(),
        source_image_epoch: 1,
        projection_revision: 7,
        target_key: "task.business.calculate-total".to_owned(),
        route_group_key: "route.business.calculate-total".to_owned(),
        route_epoch: 1,
        selected_route_member_key: decision.route_member_key.clone(),
        context: json!({"order": 42}),
        initiating_subject: "subject.test".to_owned(),
        runtime_principal: "principal.test".to_owned(),
        trace_key: "trace.10000000-0000-4000-8000-000000000001".to_owned(),
        source_graph_execution_key:
            "graph-execution.10000000-0000-4000-8000-000000000002".to_owned(),
        source_effect_key: "task-execution.10000000-0000-4000-8000-000000000003"
            .to_owned(),
        source_inquiry_key: None,
        idempotency_key: "idempotency.test.1".to_owned(),
        deadline_unix_ms: now_unix_ms() + 10_000,
        maximum_result_bytes: 1_048_576,
    };

    let outcome = client
        .delegate_peer(&decision, &request, DISTRIBUTION_KEY)
        .unwrap();

    assert_eq!(outcome.outcome, DelegationOutcomeKind::Fulfilled);
    assert!(outcome.execution_started);
    assert_eq!(outcome.result, Some(json!({"order": 42})));
    server.join().unwrap();

    let signal_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    authority
        .cells
        .lock()
        .unwrap()
        .get_mut(&target.generation.cell_key)
        .unwrap()
        .internal_endpoint = signal_listener.local_addr().unwrap().to_string();
    let server_authority = Arc::clone(&authority);
    let server_identity = Arc::clone(&target);
    let signal_server_evidence: Arc<dyn PeerTransportEvidenceSink> = evidence.clone();
    let signal_server = thread::spawn(move || {
        let (stream, _) = signal_listener.accept().unwrap();
        let mut server = TlsPeerServer::new(
            server_identity,
            server_authority,
            vec![source_peer],
            signal_server_evidence,
        )
        .unwrap();
        server
            .serve_connection(stream, &mut RecordingHandler)
            .unwrap();
    });
    let signal_decision = RouteDecision {
        route_member_key: "route-member.meta.audit.1".to_owned(),
        target_slice_key: "slice.meta.audit".to_owned(),
        target_chamber_key: "chamber.meta.audit.1".to_owned(),
        responsibility_kind: "signal".to_owned(),
        responsibility_key: "business.order.created".to_owned(),
        lane: ChamberLane::MetaSupport,
        ..decision.clone()
    };
    authority
        .routes
        .lock()
        .unwrap()
        .push(route_member(&signal_decision));
    let signal = RouteSignalRequest {
        cell_generation_key: source.generation.cell_generation_key.clone(),
        source_chamber_key: "chamber.business.source.1".to_owned(),
        source_image_epoch: 1,
        projection_revision: 7,
        signal_key: "business.order.created".to_owned(),
        route_group_key: "route.signal.order-created.audit".to_owned(),
        route_epoch: 1,
        selected_route_member_key: signal_decision.route_member_key.clone(),
        context: json!({"order": 42}),
        initiating_subject: "subject.test".to_owned(),
        runtime_principal: "principal.test".to_owned(),
        trace_key: "trace.10000000-0000-4000-8000-000000000001".to_owned(),
        source_graph_execution_key:
            "graph-execution.10000000-0000-4000-8000-000000000002".to_owned(),
        source_effect_key: "signal-emission.10000000-0000-4000-8000-000000000003"
            .to_owned(),
        source_signal_emission_key:
            "signal-emission.10000000-0000-4000-8000-000000000003".to_owned(),
        idempotency_key: "idempotency.signal.1".to_owned(),
        deadline_unix_ms: now_unix_ms() + 10_000,
    };

    let signal_outcome = client
        .signal_peer(&signal_decision, &signal, DISTRIBUTION_KEY)
        .unwrap();

    assert!(signal_outcome.accepted);
    assert!(signal_outcome.execution_started);
    signal_server.join().unwrap();

    let actor_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    authority
        .cells
        .lock()
        .unwrap()
        .get_mut(&target.generation.cell_key)
        .unwrap()
        .internal_endpoint = actor_listener.local_addr().unwrap().to_string();
    let server_authority = Arc::clone(&authority);
    let server_identity = Arc::clone(&target);
    let actor_server_evidence: Arc<dyn PeerTransportEvidenceSink> = evidence.clone();
    let actor_server = thread::spawn(move || {
        let (stream, _) = actor_listener.accept().unwrap();
        let mut server = TlsPeerServer::new(
            server_identity,
            server_authority,
            vec![actor_source_peer],
            actor_server_evidence,
        )
        .unwrap();
        server
            .serve_connection(stream, &mut RecordingHandler)
            .unwrap();
    });
    let actor_decision = RouteDecision {
        responsibility_key: "actor.order-counter".to_owned(),
        ..decision.clone()
    };
    let actor_request = actor_owner_request(&source, &target, &actor_decision);
    let actor_outcome = client
        .actor_peer(&actor_decision, &actor_request, DISTRIBUTION_KEY)
        .unwrap();
    assert_eq!(actor_outcome.outcome, DelegationOutcomeKind::Fulfilled);
    assert_eq!(actor_outcome.result, Some(json!({"order": 42})));
    actor_server.join().unwrap();
    let evidence = evidence.records.lock().unwrap();
    for phase in [
        "source_attempted",
        "source_outcome",
        "target_accepted",
        "target_started",
        "target_completed",
    ] {
        assert!(evidence.iter().any(|record| record.phase == phase));
    }
    let source_envelopes = evidence
        .iter()
        .filter(|record| record.phase == "source_outcome")
        .filter_map(|record| record.envelope_key.as_ref())
        .collect::<Vec<_>>();
    assert_eq!(source_envelopes.len(), 3);
    assert!(evidence.iter().any(|record| record.operation == "actor"));
    assert!(evidence.iter().any(|record| {
        record.phase == "target_completed"
            && record
                .envelope_key
                .as_ref()
                .is_some_and(|key| source_envelopes.contains(&key))
    }));
    let encoded = serde_json::to_string(&*evidence).unwrap();
    assert!(!encoded.contains("initiating_subject"));
    assert!(!encoded.contains("runtime_principal"));
    assert!(!encoded.contains("\"context\""));
    assert!(!encoded.contains("correlation_key"));
    assert!(evidence.iter().all(|record| {
        cadenza_chamber::valid_execution_key(
            &record.distribution_execution_key,
            "distribution-execution",
        ) && cadenza_chamber::valid_execution_key(
            &record.transport_attempt_key,
            "transport-attempt",
        )
    }));
}

fn actor_owner_request(
    source: &CellTransportIdentity,
    target: &CellTransportIdentity,
    decision: &RouteDecision,
) -> ActorOwnerDelegationRequest {
    let endpoint = GeneratedActorOwnerEndpoint {
        contract: "cadenza.generated-actor-owner-endpoint".to_owned(),
        version: "1.0.0".to_owned(),
        endpoint_task_key: "task.internal.actor-owner.fixture".to_owned(),
        source_task_key: "task.order.increment".to_owned(),
        source_task_version_key: "version.task.order.increment.0001".to_owned(),
        actor_object_key: "actor.order-counter".to_owned(),
        access: ActorEndpointAccess::Write,
        source_slice_key: decision.target_slice_key.clone(),
        chamber_key: decision.target_chamber_key.clone(),
        image_epoch: decision.target_image_epoch,
    };
    ActorOwnerDelegationRequest {
        delegation: DelegationRequest {
            ingress_key: DISTRIBUTION_KEY.to_owned(),
            task_key: endpoint.endpoint_task_key.clone(),
            context: json!({"order": 42}),
            initiating_subject: "subject.test".to_owned(),
            runtime_principal: "principal.test".to_owned(),
            trace_key: "trace.10000000-0000-4000-8000-000000000001".to_owned(),
            creates_trace: false,
            source_graph_execution_key: Some(
                "graph-execution.10000000-0000-4000-8000-000000000002".to_owned(),
            ),
            source_effect_key: Some(
                "task-execution.10000000-0000-4000-8000-000000000003".to_owned(),
            ),
            source_inquiry_key: None,
            distribution_execution_key: Some(DISTRIBUTION_KEY.to_owned()),
            transport_attempt_key: None,
            idempotency_key: "idempotency.actor.1".to_owned(),
            deadline_unix_ms: now_unix_ms() + 10_000,
            maximum_result_bytes: 1_048_576,
        },
        residency_grant: ActorResidencyGrant {
            contract: "cadenza.actor-residency-grant".to_owned(),
            version: "1.0.0".to_owned(),
            environment_key: source.generation.environment_key.clone(),
            actor_object_key: "actor.order-counter".to_owned(),
            actor_state_key_digest: format!("sha256:{}", "d".repeat(64)),
            assignment_key: "actor-assignment.order.0001".to_owned(),
            actor_assignment_epoch: 1,
            placement_unit_key: decision.unit_key.clone(),
            unit_definition_revision: decision.unit_definition_revision,
            owner_replica_key: decision.replica_key.clone(),
            owner_replica_assignment_epoch: decision.assignment_epoch,
            owner_cell_key: target.generation.cell_key.clone(),
            owner_cell_generation_key: target.generation.cell_generation_key.clone(),
            owner_slice_key: decision.target_slice_key.clone(),
            owner_chamber_key: decision.target_chamber_key.clone(),
            owner_image_digest: decision.target_image_digest.clone(),
            owner_image_epoch: decision.target_image_epoch,
            valid_until_unix_ms: now_unix_ms() + 10_000,
        },
        endpoint,
    }
}

#[test]
fn distribution_identity_replays_equal_outcomes_and_rejects_conflicts() {
    let source = transport_identity("source-idempotency");
    let target = transport_identity("target-idempotency");
    let source_peer = peer(&source);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let authority = Arc::new(TestAuthority::default());
    authority.authorize_generation(&source);
    authority.authorize_generation(&target);
    authority.cells.lock().unwrap().extend([
        enrolled_cell(&source, "127.0.0.1:41501"),
        enrolled_cell(&target, &listener.local_addr().unwrap().to_string()),
    ]);
    let decision = route_decision(&target);
    authority
        .routes
        .lock()
        .unwrap()
        .push(route_member(&decision));
    let evidence = Arc::new(RecordingEvidence::default());
    let server_authority = Arc::clone(&authority);
    let server_identity = Arc::clone(&target);
    let server_evidence = Arc::clone(&evidence);
    let server = thread::spawn(move || {
        let mut server = TlsPeerServer::new(
            server_identity,
            server_authority,
            vec![source_peer],
            server_evidence,
        )
        .unwrap();
        let mut handler = CountingHandler::default();
        let mut results = Vec::new();
        for _ in 0..3 {
            let (stream, _) = listener.accept().unwrap();
            results.push(server.serve_connection(stream, &mut handler));
        }
        (handler.delegations, results)
    });
    let mut client = TlsPeerRouteTransport::new(
        Arc::clone(&source),
        authority,
        vec![peer(&target)],
        evidence.clone(),
    )
    .unwrap();
    let request = delegation_request(&source, &decision);

    let first = client
        .delegate_peer(&decision, &request, DISTRIBUTION_KEY)
        .unwrap();
    let replay = client
        .delegate_peer(&decision, &request, DISTRIBUTION_KEY)
        .unwrap();
    let mut conflicting = request.clone();
    conflicting.context = json!({"order": 43});
    let conflict = client
        .delegate_peer(&decision, &conflicting, DISTRIBUTION_KEY)
        .unwrap();

    assert_eq!(first, replay);
    assert_eq!(conflict.outcome, DelegationOutcomeKind::TransportFailed);
    assert!(!conflict.execution_started);
    let (executions, results) = server.join().unwrap();
    assert_eq!(executions, 1);
    assert!(results[0].is_ok());
    assert!(results[1].is_ok());
    assert_eq!(
        results[2].as_ref().unwrap_err().code,
        CellFailureCode::RouteRejected
    );
    assert!(evidence
        .records
        .lock()
        .unwrap()
        .iter()
        .any(|record| record.phase == "target_replayed"));
}

#[test]
fn stale_generation_and_suspended_enrollment_fail_before_execution() {
    let source = transport_identity("source-hostile");
    let target = transport_identity("target-hostile");
    let authority = Arc::new(TestAuthority::default());
    authority.authorize_generation(&source);
    authority.authorize_generation(&target);
    authority.cells.lock().unwrap().extend([
        enrolled_cell(&source, "127.0.0.1:41901"),
        enrolled_cell(&target, "127.0.0.1:41902"),
    ]);
    let mut client = TlsPeerRouteTransport::new(
        Arc::clone(&source),
        Arc::clone(&authority),
        vec![peer(&target)],
        recording_evidence(),
    )
    .unwrap();
    let mut decision = route_decision(&target);
    decision.target_cell_generation_key =
        "cell-generation.local.target-hostile.0002".to_owned();
    let request = delegation_request(&source, &decision);

    let stale = client
        .delegate_peer(&decision, &request, DISTRIBUTION_KEY)
        .unwrap();

    assert_eq!(stale.outcome, DelegationOutcomeKind::TransportFailed);
    assert!(!stale.execution_started);

    decision.target_cell_generation_key = target.generation.cell_generation_key.clone();
    authority
        .cells
        .lock()
        .unwrap()
        .get_mut(&target.generation.cell_key)
        .unwrap()
        .status = "suspended".to_owned();
    let suspended = client
        .delegate_peer(
            &decision,
            &delegation_request(&source, &decision),
            DISTRIBUTION_KEY,
        )
        .unwrap();

    assert_eq!(suspended.outcome, DelegationOutcomeKind::TransportFailed);
    assert!(!suspended.execution_started);
}

#[test]
fn mandatory_source_evidence_failure_fails_the_operation_closed() {
    let source = transport_identity("source-evidence-failure");
    let target = transport_identity("target-evidence-failure");
    let authority = Arc::new(TestAuthority::default());
    authority.authorize_generation(&source);
    authority.authorize_generation(&target);
    authority.cells.lock().unwrap().extend([
        enrolled_cell(&source, "127.0.0.1:41911"),
        enrolled_cell(&target, "127.0.0.1:41912"),
    ]);
    let decision = route_decision(&target);
    let mut client = TlsPeerRouteTransport::new(
        Arc::clone(&source),
        authority,
        vec![peer(&target)],
        Arc::new(RejectingEvidence),
    )
    .unwrap();

    let outcome = client
        .delegate_peer(
            &decision,
            &delegation_request(&source, &decision),
            DISTRIBUTION_KEY,
        )
        .unwrap();

    assert_eq!(outcome.outcome, DelegationOutcomeKind::TransportFailed);
    assert!(!outcome.execution_started);
    assert_eq!(
        outcome.failure.as_ref().unwrap().code,
        "peer_transport_failed"
    );
}

#[test]
fn target_evidence_failure_rejects_before_peer_execution() {
    let source = transport_identity("source-target-evidence-failure");
    let target = transport_identity("target-evidence-failure");
    let source_peer = peer(&source);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let authority = Arc::new(TestAuthority::default());
    authority.authorize_generation(&source);
    authority.authorize_generation(&target);
    authority.cells.lock().unwrap().extend([
        enrolled_cell(&source, "127.0.0.1:41401"),
        enrolled_cell(&target, &listener.local_addr().unwrap().to_string()),
    ]);
    let decision = route_decision(&target);
    authority
        .routes
        .lock()
        .unwrap()
        .push(route_member(&decision));
    let server_authority = Arc::clone(&authority);
    let server_identity = Arc::clone(&target);
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut server = TlsPeerServer::new(
            server_identity,
            server_authority,
            vec![source_peer],
            Arc::new(RejectingEvidence),
        )
        .unwrap();
        let mut handler = CountingHandler::default();
        let result = server.serve_connection(stream, &mut handler);
        (result, handler.delegations)
    });
    let mut client = TlsPeerRouteTransport::new(
        Arc::clone(&source),
        authority,
        vec![peer(&target)],
        recording_evidence(),
    )
    .unwrap();

    let outcome = client
        .delegate_peer(
            &decision,
            &delegation_request(&source, &decision),
            DISTRIBUTION_KEY,
        )
        .unwrap();

    assert_eq!(outcome.outcome, DelegationOutcomeKind::TransportFailed);
    assert!(!outcome.execution_started);
    let (server_result, executions) = server.join().unwrap();
    assert!(server_result.is_err());
    assert_eq!(executions, 0);
}

#[test]
fn source_generation_drift_after_open_rejects_before_target_execution() {
    let source = transport_identity("source-generation-drift");
    let target = transport_identity("target-generation-drift");
    let source_peer = peer(&source);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let authority = Arc::new(TestAuthority::default());
    authority.authorize_generation(&source);
    authority.authorize_generation(&target);
    authority.cells.lock().unwrap().extend([
        enrolled_cell(&source, "127.0.0.1:41411"),
        enrolled_cell(&target, &listener.local_addr().unwrap().to_string()),
    ]);
    let decision = route_decision(&target);
    authority
        .routes
        .lock()
        .unwrap()
        .push(route_member(&decision));
    *authority.generation_check_budget.lock().unwrap() = Some(1);
    let server_authority = Arc::clone(&authority);
    let server_identity = Arc::clone(&target);
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut server = TlsPeerServer::new(
            server_identity,
            server_authority,
            vec![source_peer],
            recording_evidence(),
        )
        .unwrap();
        let mut handler = CountingHandler::default();
        let result = server.serve_connection(stream, &mut handler);
        (result, handler.delegations)
    });
    let mut client = TlsPeerRouteTransport::new(
        Arc::clone(&source),
        authority,
        vec![peer(&target)],
        recording_evidence(),
    )
    .unwrap();

    let outcome = client
        .delegate_peer(
            &decision,
            &delegation_request(&source, &decision),
            DISTRIBUTION_KEY,
        )
        .unwrap();

    assert_eq!(outcome.outcome, DelegationOutcomeKind::TransportFailed);
    assert!(outcome.execution_started);
    let (server_result, executions) = server.join().unwrap();
    assert_eq!(
        server_result.unwrap_err().code,
        CellFailureCode::RouteRejected
    );
    assert_eq!(executions, 0);
}

#[test]
fn assignment_drift_is_rejected_before_the_proceed_boundary() {
    let source = transport_identity("source-drift");
    let target = transport_identity("target-drift");
    let source_peer = peer(&source);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let authority = Arc::new(TestAuthority::default());
    authority.authorize_generation(&source);
    authority.authorize_generation(&target);
    authority.cells.lock().unwrap().extend([
        enrolled_cell(&source, "127.0.0.1:41801"),
        enrolled_cell(&target, &listener.local_addr().unwrap().to_string()),
    ]);
    let decision = route_decision(&target);
    let mut drifted = route_member(&decision);
    drifted.assignment_epoch = 2;
    authority.routes.lock().unwrap().push(drifted);
    let server_authority = Arc::clone(&authority);
    let server_identity = Arc::clone(&target);
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut server = TlsPeerServer::new(
            server_identity,
            server_authority,
            vec![source_peer],
            recording_evidence(),
        )
        .unwrap();
        server.serve_connection(stream, &mut RecordingHandler)
    });
    let mut client = TlsPeerRouteTransport::new(
        Arc::clone(&source),
        authority,
        vec![peer(&target)],
        recording_evidence(),
    )
    .unwrap();

    let outcome = client
        .delegate_peer(
            &decision,
            &delegation_request(&source, &decision),
            DISTRIBUTION_KEY,
        )
        .unwrap();

    assert_eq!(outcome.outcome, DelegationOutcomeKind::TransportFailed);
    assert!(!outcome.execution_started);
    assert_eq!(
        server.join().unwrap().unwrap_err().code,
        CellFailureCode::RouteRejected
    );
}

#[test]
fn connection_loss_after_proceed_preserves_started_state() {
    let source = transport_identity("source-loss");
    let target = transport_identity("target-loss");
    let source_peer = peer(&source);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let authority = Arc::new(TestAuthority::default());
    authority.authorize_generation(&source);
    authority.authorize_generation(&target);
    authority.cells.lock().unwrap().extend([
        enrolled_cell(&source, "127.0.0.1:41701"),
        enrolled_cell(&target, &listener.local_addr().unwrap().to_string()),
    ]);
    let decision = route_decision(&target);
    authority
        .routes
        .lock()
        .unwrap()
        .push(route_member(&decision));
    let server_authority = Arc::clone(&authority);
    let server_identity = Arc::clone(&target);
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut server = TlsPeerServer::new(
            server_identity,
            server_authority,
            vec![source_peer],
            recording_evidence(),
        )
        .unwrap();
        server
            .serve_connection(stream, &mut PanickingHandler)
            .unwrap();
    });
    let mut client = TlsPeerRouteTransport::new(
        Arc::clone(&source),
        authority,
        vec![peer(&target)],
        recording_evidence(),
    )
    .unwrap();

    let outcome = client
        .delegate_peer(
            &decision,
            &delegation_request(&source, &decision),
            DISTRIBUTION_KEY,
        )
        .unwrap();

    assert_eq!(outcome.outcome, DelegationOutcomeKind::TransportFailed);
    assert!(outcome.execution_started);
    assert!(server.join().is_err());
}

#[test]
fn oversized_result_is_rejected_with_started_state_preserved() {
    let source = transport_identity("source-result-bound");
    let target = transport_identity("target-result-bound");
    let source_peer = peer(&source);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let authority = Arc::new(TestAuthority::default());
    authority.authorize_generation(&source);
    authority.authorize_generation(&target);
    authority.cells.lock().unwrap().extend([
        enrolled_cell(&source, "127.0.0.1:41601"),
        enrolled_cell(&target, &listener.local_addr().unwrap().to_string()),
    ]);
    let decision = route_decision(&target);
    authority
        .routes
        .lock()
        .unwrap()
        .push(route_member(&decision));
    let server_authority = Arc::clone(&authority);
    let server_identity = Arc::clone(&target);
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut server = TlsPeerServer::new(
            server_identity,
            server_authority,
            vec![source_peer],
            recording_evidence(),
        )
        .unwrap();
        server.serve_connection(stream, &mut OversizedResultHandler)
    });
    let mut client = TlsPeerRouteTransport::new(
        Arc::clone(&source),
        authority,
        vec![peer(&target)],
        recording_evidence(),
    )
    .unwrap();
    let mut request = delegation_request(&source, &decision);
    request.maximum_result_bytes = 1;

    let outcome = client
        .delegate_peer(&decision, &request, DISTRIBUTION_KEY)
        .unwrap();

    assert_eq!(outcome.outcome, DelegationOutcomeKind::TransportFailed);
    assert!(outcome.execution_started);
    assert_eq!(
        server.join().unwrap().unwrap_err().code,
        CellFailureCode::RouteRejected
    );
}

fn transport_identity(name: &str) -> Arc<CellTransportIdentity> {
    let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let certificate = CertificateParams::new(vec!["127.0.0.1".to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    Arc::new(
        CellTransportIdentity::from_pkcs8(
            CellGenerationIdentity {
                environment_key: "environment.local.primary".to_owned(),
                cell_key: format!("cell.local.{name}.1"),
                cell_generation_key: format!("cell-generation.local.{name}.0001"),
            },
            format!("keyref://cell/local/{name}/1/transport"),
            certificate.der().to_vec(),
            key.serialize_der(),
        )
        .unwrap(),
    )
}

fn peer(identity: &CellTransportIdentity) -> PeerCertificate {
    PeerCertificate::from_der(
        identity.generation.cell_key.clone(),
        identity.transport_public_key_ref.clone(),
        identity.certificate_der().to_vec(),
    )
    .unwrap()
}

fn enrolled_cell(
    identity: &CellTransportIdentity,
    endpoint: &str,
) -> (String, DistributionCell) {
    (
        identity.generation.cell_key.clone(),
        DistributionCell {
            environment_key: identity.generation.environment_key.clone(),
            cell_key: identity.generation.cell_key.clone(),
            trust_profile: "standard".to_owned(),
            cell_public_key_ref: "keyref://cell/control".to_owned(),
            transport_public_key_ref: identity.transport_public_key_ref.clone(),
            transport_key_digest: identity.transport_key_digest.clone(),
            evidence_public_key_ref: format!(
                "keyref://{}/evidence",
                identity.generation.cell_key
            ),
            evidence_key_digest: format!("sha256:{}", "e".repeat(64)),
            internal_endpoint: endpoint.to_owned(),
            transport_protocol: "cadenza-cell-tls-v0".to_owned(),
            capability_grants: vec![],
            slot_capacity: 1,
            status: "active".to_owned(),
            enrolled_at: "2026-07-14T00:00:00Z".to_owned(),
        },
    )
}

fn route_decision(target: &CellTransportIdentity) -> RouteDecision {
    RouteDecision {
        route_member_key: "route-member.business.target.1".to_owned(),
        unit_key: "unit.business.test".to_owned(),
        unit_definition_revision: 1,
        replica_key: "replica.business.test.0001".to_owned(),
        target_cell_key: target.generation.cell_key.clone(),
        target_cell_generation_key: target.generation.cell_generation_key.clone(),
        target_slice_key: "slice.business.test".to_owned(),
        target_chamber_key: "chamber.business.target.1".to_owned(),
        target_image_digest: format!("sha256:{}", "7".repeat(64)),
        target_image_epoch: 1,
        assignment_epoch: 1,
        responsibility_kind: "task".to_owned(),
        responsibility_key: "task.business.calculate-total".to_owned(),
        lane: ChamberLane::Business,
        valid_until_unix_ms: 4_000_000_000_000,
    }
}

fn route_member(decision: &RouteDecision) -> RouteMember {
    RouteMember {
        route_member_key: decision.route_member_key.clone(),
        unit_key: decision.unit_key.clone(),
        unit_definition_revision: decision.unit_definition_revision,
        replica_key: decision.replica_key.clone(),
        assignment_epoch: decision.assignment_epoch,
        cell_key: decision.target_cell_key.clone(),
        cell_generation_key: decision.target_cell_generation_key.clone(),
        slice_key: decision.target_slice_key.clone(),
        lane: decision.lane.clone(),
        member_chamber_key: decision.target_chamber_key.clone(),
        image_digest: decision.target_image_digest.clone(),
        image_epoch: decision.target_image_epoch,
        responsibility_kind: decision.responsibility_kind.clone(),
        responsibility_key: decision.responsibility_key.clone(),
        route_epoch: 1,
        valid_until_unix_ms: decision.valid_until_unix_ms,
    }
}

fn delegation_request(
    source: &CellTransportIdentity,
    decision: &RouteDecision,
) -> RouteDelegationRequest {
    RouteDelegationRequest {
        cell_generation_key: source.generation.cell_generation_key.clone(),
        source_chamber_key: "chamber.business.source.1".to_owned(),
        source_image_epoch: 1,
        projection_revision: 7,
        target_key: decision.responsibility_key.clone(),
        route_group_key: "route.business.calculate-total".to_owned(),
        route_epoch: 1,
        selected_route_member_key: decision.route_member_key.clone(),
        context: json!({"order": 42}),
        initiating_subject: "subject.test".to_owned(),
        runtime_principal: "principal.test".to_owned(),
        trace_key: "trace.10000000-0000-4000-8000-000000000001".to_owned(),
        source_graph_execution_key:
            "graph-execution.10000000-0000-4000-8000-000000000002".to_owned(),
        source_effect_key: "task-execution.10000000-0000-4000-8000-000000000003"
            .to_owned(),
        source_inquiry_key: None,
        idempotency_key: "idempotency.test.hostile".to_owned(),
        deadline_unix_ms: now_unix_ms() + 10_000,
        maximum_result_bytes: 1_048_576,
    }
}

fn now_unix_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

fn unavailable() -> CellError {
    CellError::new(
        CellFailureCode::ProviderUnavailable,
        "test authority unavailable",
    )
}
