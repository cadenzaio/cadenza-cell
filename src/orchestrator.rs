use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::sync::Arc;

use cadenza_chamber::{
    ActorMutationCommitRequest, ActorMutationCommitResult, ActorMutationOutcomeRequest,
    ActorMutationOutcomeResult, ActorOwnerDelegationRequest, ActorStateHydrationRequest,
    ActorStateHydrationResult, ActorTransportRequest, AdapterFailure,
    AuthorityAccessBroker, CapabilityFacadeBroker, ChamberAuthorityProjection,
    ChamberError, ChamberFailureCode, ChamberHostPort, DelegationOutcome,
    DelegationOutcomeKind, DelegationRequest, DirectRouteGroup,
    ProjectionAcknowledgement, RouteDelegationRequest, RouteSignalRequest,
    RouteTransportBroker, SignalOutcome, SignalRequest,
};
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::{
    ActorInvocationAccess, ActorInvocationRequest, ActorInvocationRoute,
    ActorInvocationRouteKind, ActorLifecycleEvidence, ActorLifecycleEvidenceSink,
    ActorOwnerCoordinator, ActorOwnerResolver, ActorStatePersistenceProvider, CellError,
    CellFailureCode, ChamberClient, ChamberRecord, ChamberServiceState,
    ConvergenceRouteGroup, DiscardActorLifecycleEvidence, DistributionAuthorityReader,
    HostMetaAuthority, PeerExecutionHandler, RouteDecision, RouteInstallKind,
    RouteMemberBinding,
};

const DISTRIBUTION_EVIDENCE_CONTRACT: &str =
    "cadenza.cell-distribution-execution-evidence";
const DISTRIBUTION_EVIDENCE_VERSION: &str = "0.1.0";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistributionExecutionEvidence {
    pub contract: String,
    pub version: String,
    pub observed_at_unix_ms: u64,
    pub phase: String,
    pub environment_key: String,
    pub cell_key: String,
    pub cell_generation_key: String,
    pub trace_key: String,
    pub source_graph_execution_key: String,
    pub source_effect_key: String,
    pub source_signal_emission_key: Option<String>,
    pub source_inquiry_key: Option<String>,
    pub distribution_execution_key: String,
    pub route_member_key: String,
    pub target_cell_key: String,
    pub target_cell_generation_key: String,
    pub target_chamber_key: String,
    pub operation: String,
    pub outcome: String,
    pub execution_started: bool,
    pub failure_code: Option<String>,
    pub evidence_digest: String,
}

pub trait DistributionExecutionEvidenceSink: Send + Sync {
    fn append_distribution_execution_evidence(
        &self,
        evidence: &DistributionExecutionEvidence,
    ) -> Result<(), CellError>;
}

pub trait ChamberControl {
    fn apply_projection(
        &mut self,
        projection: ChamberAuthorityProjection,
    ) -> Result<ProjectionAcknowledgement, CellError>;

    fn drain(&mut self) -> Result<(), CellError>;

    fn stop(&mut self) -> Result<(), CellError>;

    fn delegate(
        &mut self,
        request: DelegationRequest,
        route_transport: &mut dyn RouteTransportBroker,
    ) -> Result<DelegationOutcome, CellError>;

    fn delegate_actor_owner(
        &mut self,
        _request: ActorOwnerDelegationRequest,
        _route_transport: &mut dyn RouteTransportBroker,
    ) -> Result<DelegationOutcome, CellError> {
        Err(CellError::new(
            CellFailureCode::ActorAuthorityUnavailable,
            "actor owner delegation is unavailable",
        ))
    }

    fn deliver_signal(
        &mut self,
        request: SignalRequest,
        no_forward: bool,
        route_transport: &mut dyn RouteTransportBroker,
    ) -> Result<SignalOutcome, CellError>;
}

pub struct ManagedChamberClient<
    T,
    H,
    B,
    C = crate::chamber_client::RejectCapabilityFacade,
> {
    client: ChamberClient<T>,
    host: H,
    authority_broker: B,
    capability_broker: C,
}

impl<T, H, B>
    ManagedChamberClient<T, H, B, crate::chamber_client::RejectCapabilityFacade>
{
    pub fn new(client: ChamberClient<T>, host: H, authority_broker: B) -> Self {
        Self {
            client,
            host,
            authority_broker,
            capability_broker: crate::chamber_client::RejectCapabilityFacade,
        }
    }
}

impl<T, H, B, C> ManagedChamberClient<T, H, B, C> {
    pub fn with_capability_broker(
        client: ChamberClient<T>,
        host: H,
        authority_broker: B,
        capability_broker: C,
    ) -> Self {
        Self {
            client,
            host,
            authority_broker,
            capability_broker,
        }
    }

    pub fn host(&self) -> &H {
        &self.host
    }
}

impl<T, H, B, C> ChamberControl for ManagedChamberClient<T, H, B, C>
where
    T: Read + Write,
    H: ChamberHostPort,
    B: AuthorityAccessBroker,
    C: CapabilityFacadeBroker,
{
    fn apply_projection(
        &mut self,
        projection: ChamberAuthorityProjection,
    ) -> Result<ProjectionAcknowledgement, CellError> {
        self.client.apply_projection(projection)
    }

    fn drain(&mut self) -> Result<(), CellError> {
        self.client.drain_with_host(&mut self.host)
    }

    fn stop(&mut self) -> Result<(), CellError> {
        self.client.stop_with_host(&mut self.host)
    }

    fn delegate(
        &mut self,
        request: DelegationRequest,
        route_transport: &mut dyn RouteTransportBroker,
    ) -> Result<DelegationOutcome, CellError> {
        self.client.delegate_with_runtime_access(
            request,
            &mut self.host,
            &mut self.authority_broker,
            route_transport,
            &mut self.capability_broker,
        )
    }

    fn delegate_actor_owner(
        &mut self,
        request: ActorOwnerDelegationRequest,
        route_transport: &mut dyn RouteTransportBroker,
    ) -> Result<DelegationOutcome, CellError> {
        self.client.delegate_actor_owner_with_runtime_access(
            request,
            &mut self.host,
            &mut self.authority_broker,
            route_transport,
            &mut self.capability_broker,
        )
    }

    fn deliver_signal(
        &mut self,
        request: SignalRequest,
        no_forward: bool,
        route_transport: &mut dyn RouteTransportBroker,
    ) -> Result<SignalOutcome, CellError> {
        self.client.deliver_signal_with_capabilities(
            request,
            no_forward,
            &mut self.host,
            &mut self.capability_broker,
            route_transport,
        )
    }
}

pub trait PeerRouteTransport {
    fn delegate_peer(
        &mut self,
        decision: &crate::RouteDecision,
        request: &RouteDelegationRequest,
        distribution_execution_key: &str,
    ) -> Result<DelegationOutcome, ChamberError>;

    fn signal_peer(
        &mut self,
        decision: &crate::RouteDecision,
        request: &RouteSignalRequest,
        distribution_execution_key: &str,
    ) -> Result<SignalOutcome, ChamberError>;

    fn actor_peer(
        &mut self,
        _decision: &crate::RouteDecision,
        _request: &ActorOwnerDelegationRequest,
        _distribution_execution_key: &str,
    ) -> Result<DelegationOutcome, ChamberError> {
        Ok(delegation_failure(
            DelegationOutcomeKind::TransportFailed,
            "actor_peer_transport_unavailable",
            "actor peer transport is not configured",
            false,
        ))
    }
}

pub struct DisconnectedPeerTransport;

impl PeerRouteTransport for DisconnectedPeerTransport {
    fn delegate_peer(
        &mut self,
        _decision: &crate::RouteDecision,
        _request: &RouteDelegationRequest,
        _distribution_execution_key: &str,
    ) -> Result<DelegationOutcome, ChamberError> {
        Ok(delegation_failure(
            DelegationOutcomeKind::TransportFailed,
            "peer_transport_unavailable",
            "cell peer transport is not configured",
            false,
        ))
    }

    fn signal_peer(
        &mut self,
        _decision: &crate::RouteDecision,
        _request: &RouteSignalRequest,
        _distribution_execution_key: &str,
    ) -> Result<SignalOutcome, ChamberError> {
        Ok(signal_failure(
            "peer_transport_unavailable",
            "cell peer transport is not configured",
            false,
        ))
    }
}

pub struct CellOrchestrator {
    authority: HostMetaAuthority,
    controls: BTreeMap<String, Box<dyn ChamberControl>>,
    peer_transport: Box<dyn PeerRouteTransport>,
    distribution_evidence: Arc<dyn DistributionExecutionEvidenceSink>,
    actor_owner: Option<ActorOwnerCoordinator<Box<dyn ActorOwnerResolver>>>,
    actor_persistence: Option<Box<dyn ActorStatePersistenceProvider>>,
    actor_drains: BTreeSet<String>,
    actor_evidence: Arc<dyn ActorLifecycleEvidenceSink>,
}

impl RouteTransportBroker for CellOrchestrator {
    fn delegate_route(
        &mut self,
        request: &RouteDelegationRequest,
    ) -> Result<DelegationOutcome, ChamberError> {
        if deadline_expired(request.deadline_unix_ms)? {
            return Ok(delegation_failure(
                DelegationOutcomeKind::TransportFailed,
                "deadline_exceeded",
                "route delegation deadline expired before target ingress",
                false,
            ));
        }
        let decision = match self.authority.validate_route_delegation(request) {
            Ok(decision) => decision,
            Err(rejection) => return Ok(route_rejection(rejection)),
        };
        let distribution_execution_key =
            crate::execution_identity::random_execution_key("distribution-execution")
                .map_err(distribution_identity_error)?;
        self.record_delegation_distribution(
            &decision,
            request,
            &distribution_execution_key,
            "requested",
            "accepted",
            false,
            None,
        )?;
        if decision.target_cell_key != self.authority.generation().cell_key {
            let outcome = self.peer_transport.delegate_peer(
                &decision,
                request,
                &distribution_execution_key,
            )?;
            self.record_delegation_distribution(
                &decision,
                request,
                &distribution_execution_key,
                "completed",
                delegation_outcome_name(outcome.outcome),
                outcome.execution_started,
                outcome
                    .failure
                    .as_ref()
                    .map(|failure| failure.code.as_str()),
            )?;
            return Ok(outcome);
        }
        let mut control = self
            .controls
            .remove(&decision.target_chamber_key)
            .ok_or_else(|| unavailable("validated target omitted chamber control"))?;
        let target_request = DelegationRequest {
            ingress_key: distribution_execution_key.clone(),
            task_key: request.target_key.clone(),
            context: request.context.clone(),
            initiating_subject: request.initiating_subject.clone(),
            runtime_principal: request.runtime_principal.clone(),
            trace_key: request.trace_key.clone(),
            creates_trace: false,
            source_graph_execution_key: Some(request.source_graph_execution_key.clone()),
            source_effect_key: Some(request.source_effect_key.clone()),
            source_inquiry_key: request.source_inquiry_key.clone(),
            distribution_execution_key: Some(distribution_execution_key.clone()),
            transport_attempt_key: None,
            idempotency_key: request.idempotency_key.clone(),
            deadline_unix_ms: request.deadline_unix_ms,
            maximum_result_bytes: request.maximum_result_bytes,
        };
        let outcome = control
            .delegate(target_request, self)
            .unwrap_or_else(|error| {
                delegation_failure(
                    DelegationOutcomeKind::TransportFailed,
                    "target_transport_failed",
                    &error.message,
                    true,
                )
            });
        self.controls
            .insert(decision.target_chamber_key.clone(), control);
        self.record_delegation_distribution(
            &decision,
            request,
            &distribution_execution_key,
            "completed",
            delegation_outcome_name(outcome.outcome),
            outcome.execution_started,
            outcome
                .failure
                .as_ref()
                .map(|failure| failure.code.as_str()),
        )?;
        Ok(outcome)
    }

    fn forward_signal(
        &mut self,
        request: &RouteSignalRequest,
    ) -> Result<SignalOutcome, ChamberError> {
        if deadline_expired(request.deadline_unix_ms)? {
            return Ok(signal_failure(
                "deadline_exceeded",
                "route signal deadline expired before target ingress",
                false,
            ));
        }
        let decision = match self.authority.validate_route_signal(request) {
            Ok(decision) => decision,
            Err(rejection) => {
                return Ok(signal_failure(
                    route_rejection_code(rejection),
                    "cell rejected the source-selected signal route",
                    false,
                ))
            }
        };
        let distribution_execution_key =
            crate::execution_identity::random_execution_key("distribution-execution")
                .map_err(distribution_identity_error)?;
        self.record_signal_distribution(
            &decision,
            request,
            &distribution_execution_key,
            "requested",
            "accepted",
            false,
            None,
        )?;
        if decision.target_cell_key != self.authority.generation().cell_key {
            let outcome = self.peer_transport.signal_peer(
                &decision,
                request,
                &distribution_execution_key,
            )?;
            self.record_signal_distribution(
                &decision,
                request,
                &distribution_execution_key,
                "completed",
                if outcome.accepted {
                    "accepted"
                } else {
                    "rejected"
                },
                outcome.execution_started,
                outcome
                    .failure
                    .as_ref()
                    .map(|failure| failure.code.as_str()),
            )?;
            return Ok(outcome);
        }
        let mut control = self
            .controls
            .remove(&decision.target_chamber_key)
            .ok_or_else(|| {
                unavailable("validated signal target omitted chamber control")
            })?;
        let target_request = SignalRequest {
            ingress_key: distribution_execution_key.clone(),
            signal: request.signal_key.clone(),
            context: request.context.clone(),
            initiating_subject: request.initiating_subject.clone(),
            runtime_principal: request.runtime_principal.clone(),
            trace_key: request.trace_key.clone(),
            creates_trace: false,
            source_graph_execution_key: Some(request.source_graph_execution_key.clone()),
            source_effect_key: Some(request.source_effect_key.clone()),
            source_signal_emission_key: Some(request.source_signal_emission_key.clone()),
            distribution_execution_key: Some(distribution_execution_key.clone()),
            transport_attempt_key: None,
            idempotency_key: request.idempotency_key.clone(),
            deadline_unix_ms: request.deadline_unix_ms,
        };
        let outcome = control
            .deliver_signal(target_request, true, self)
            .unwrap_or_else(|error| {
                signal_failure("target_transport_failed", &error.message, true)
            });
        self.controls
            .insert(decision.target_chamber_key.clone(), control);
        self.record_signal_distribution(
            &decision,
            request,
            &distribution_execution_key,
            "completed",
            if outcome.accepted {
                "accepted"
            } else {
                "rejected"
            },
            outcome.execution_started,
            outcome
                .failure
                .as_ref()
                .map(|failure| failure.code.as_str()),
        )?;
        Ok(outcome)
    }

    fn invoke_actor(
        &mut self,
        request: &ActorTransportRequest,
    ) -> Result<serde_json::Value, ChamberError> {
        if deadline_expired(request.deadline_unix_ms)? {
            return Ok(serde_json::json!({
                "outcome": "retryable_reject",
                "execution_started": false,
                "failure": {
                    "code": "deadline_exceeded",
                    "message": "actor invocation deadline expired before owner resolution",
                    "execution_started": false
                }
            }));
        }
        let source = self
            .authority
            .chambers()
            .get(&request.source_chamber_key)
            .filter(|record| {
                record.state == ChamberServiceState::Ready
                    && record.image_epoch == request.source_image_epoch
            })
            .ok_or_else(|| unavailable("actor invocation source Chamber is stale"))?;
        if request.cell_generation_key != self.authority.generation().cell_generation_key
            || source.source_slice_key.is_empty()
        {
            return Err(unavailable("actor invocation source generation is stale"));
        }
        let coordinator = self.actor_owner.as_ref().ok_or_else(|| {
            unavailable("Cell has no installed actor assignment authority")
        })?;
        let actor_state_key_digest = crate::state_key_digest(&request.actor_state_key);
        let route = match coordinator.resolve(ActorInvocationRequest {
            actor_object_key: &request.actor_object_key,
            actor_state_key: &request.actor_state_key,
            source_task_key: &request.source_task_key,
            source_task_version_key: &request.source_task_version_key,
            access: match request.access {
                cadenza_chamber::ActorEndpointAccess::Read => ActorInvocationAccess::Read,
                cadenza_chamber::ActorEndpointAccess::Write => {
                    ActorInvocationAccess::Write
                }
            },
            resolved_at_unix_ms: unix_millis()?,
        }) {
            Ok(route) => route,
            Err(error) => {
                let mut evidence = self.actor_invocation_evidence(
                    "assignment_failed",
                    "persistence",
                    "failed",
                    request,
                    &actor_state_key_digest,
                )?;
                evidence.failure_class = Some(actor_failure_class(error.code).to_owned());
                self.record_actor_evidence(evidence)?;
                return Err(actor_persistence_error(error));
            }
        };
        self.record_actor_route_evidence(request, &actor_state_key_digest, &route)?;
        if route.kind == ActorInvocationRouteKind::Remote {
            let distribution_execution_key =
                crate::execution_identity::random_execution_key("distribution-execution")
                    .map_err(distribution_identity_error)?;
            let owner_request = ActorOwnerDelegationRequest {
                delegation: actor_owner_delegation(
                    request,
                    &route.endpoint.endpoint_task_key,
                    distribution_execution_key.clone(),
                ),
                residency_grant: route.residency_grant,
                endpoint: route.endpoint,
            };
            let decision = actor_route_decision(&route.assignment);
            let outcome = self.peer_transport.actor_peer(
                &decision,
                &owner_request,
                &distribution_execution_key,
            )?;
            return serde_json::to_value(outcome)
                .map_err(|_| unavailable("remote actor owner outcome is invalid"));
        }
        if route.assignment.owner_chamber_key == request.source_chamber_key {
            return Ok(serde_json::json!({
                "outcome": "execute_local",
                "residency_grant": route.residency_grant,
                "endpoint": route.endpoint
            }));
        }
        let target_chamber_key = route.assignment.owner_chamber_key.clone();
        let distribution_execution_key =
            crate::execution_identity::random_execution_key("distribution-execution")
                .map_err(distribution_identity_error)?;
        let mut control = self
            .controls
            .remove(&target_chamber_key)
            .ok_or_else(|| unavailable("actor owner Chamber control is unavailable"))?;
        let outcome = control.delegate_actor_owner(
            ActorOwnerDelegationRequest {
                delegation: actor_owner_delegation(
                    request,
                    &route.endpoint.endpoint_task_key,
                    distribution_execution_key,
                ),
                residency_grant: route.residency_grant,
                endpoint: route.endpoint,
            },
            self,
        );
        self.controls.insert(target_chamber_key, control);
        serde_json::to_value(outcome.map_err(|error| unavailable(error.message))?)
            .map_err(|_| unavailable("actor owner outcome is not serializable"))
    }

    fn hydrate_actor(
        &mut self,
        request: &ActorStateHydrationRequest,
    ) -> Result<ActorStateHydrationResult, ChamberError> {
        self.validate_actor_persistence_authority(&request.authority)?;
        let result = self.actor_persistence.as_ref().map_or_else(
            || {
                Err(CellError::new(
                    CellFailureCode::ActorAuthorityUnavailable,
                    "Cell has no actor state persistence provider",
                ))
            },
            |provider| provider.hydrate(request),
        );
        let mut evidence = self.actor_persistence_evidence(
            if result.is_ok() {
                "hydration_succeeded"
            } else {
                "hydration_failed"
            },
            if result.is_ok() { "accepted" } else { "failed" },
            &request.authority,
            &request.execution,
        )?;
        match &result {
            Ok(value) => {
                evidence.committed_state_version =
                    (value.state_version > 0).then_some(value.state_version);
                evidence.state_digest = value.state_digest.clone();
            }
            Err(error) => {
                evidence.failure_class = Some(actor_failure_class(error.code).to_owned());
            }
        }
        self.record_actor_evidence(evidence)?;
        result.map_err(actor_persistence_error)
    }

    fn commit_actor_mutation(
        &mut self,
        request: &ActorMutationCommitRequest,
    ) -> Result<ActorMutationCommitResult, ChamberError> {
        self.validate_actor_persistence_authority(&request.authority)?;
        let result = self.actor_persistence.as_ref().map_or_else(
            || {
                Err(CellError::new(
                    CellFailureCode::ActorAuthorityUnavailable,
                    "Cell has no actor state persistence provider",
                ))
            },
            |provider| provider.commit(request),
        );
        let (event_type, outcome) = match &result {
            Ok(value) => match value.outcome {
                cadenza_chamber::ActorMutationCommitOutcome::Committed => {
                    ("commit_accepted", "committed")
                }
                cadenza_chamber::ActorMutationCommitOutcome::Replayed => {
                    ("commit_replayed", "replayed")
                }
            },
            Err(_) => ("commit_failed", "failed"),
        };
        let mut evidence = self.actor_persistence_evidence(
            event_type,
            outcome,
            &request.authority,
            &request.execution,
        )?;
        evidence.actor_mutation_key = Some(request.actor_mutation_key.clone());
        evidence.expected_state_version = Some(request.expected_state_version);
        match &result {
            Ok(value) => {
                evidence.committed_state_version = Some(value.committed_state_version);
                evidence.state_digest = Some(value.state_digest.clone());
                evidence.result_digest = Some(value.result_digest.clone());
            }
            Err(error) => {
                evidence.failure_class = Some(
                    if error.code == CellFailureCode::ActorAuthorityUnavailable {
                        "uncertain_commit"
                    } else {
                        actor_failure_class(error.code)
                    }
                    .to_owned(),
                );
            }
        }
        self.record_actor_evidence(evidence)?;
        result.map_err(actor_persistence_error)
    }

    fn resolve_actor_mutation(
        &mut self,
        request: &ActorMutationOutcomeRequest,
    ) -> Result<ActorMutationOutcomeResult, ChamberError> {
        self.validate_actor_persistence_authority(&request.authority)?;
        let result = self.actor_persistence.as_ref().map_or_else(
            || {
                Err(CellError::new(
                    CellFailureCode::ActorAuthorityUnavailable,
                    "Cell has no actor state persistence provider",
                ))
            },
            |provider| provider.resolve_outcome(request),
        );
        let (event_type, outcome) = match &result {
            Ok(value) => match value.status {
                cadenza_chamber::ActorMutationStatus::Committed => {
                    ("commit_outcome_committed", "committed")
                }
                cadenza_chamber::ActorMutationStatus::NotFound => {
                    ("commit_outcome_not_found", "not_found")
                }
            },
            Err(_) => ("commit_outcome_failed", "failed"),
        };
        let mut evidence = self.actor_persistence_evidence(
            event_type,
            outcome,
            &request.authority,
            &request.execution,
        )?;
        evidence.actor_mutation_key = Some(request.actor_mutation_key.clone());
        match &result {
            Ok(value) => {
                evidence.expected_state_version = value.expected_state_version;
                evidence.committed_state_version = value.committed_state_version;
                evidence.state_digest = value.state_digest.clone();
                evidence.result_digest = value.result_digest.clone();
            }
            Err(error) => {
                evidence.failure_class = Some(actor_failure_class(error.code).to_owned());
            }
        }
        self.record_actor_evidence(evidence)?;
        result.map_err(actor_persistence_error)
    }
}

fn actor_owner_delegation(
    request: &ActorTransportRequest,
    endpoint_task_key: &str,
    distribution_execution_key: String,
) -> DelegationRequest {
    DelegationRequest {
        ingress_key: distribution_execution_key.clone(),
        task_key: endpoint_task_key.to_owned(),
        context: request.context.clone(),
        initiating_subject: request.initiating_subject.clone(),
        runtime_principal: request.runtime_principal.clone(),
        trace_key: request.trace_key.clone(),
        creates_trace: false,
        source_graph_execution_key: Some(request.source_graph_execution_key.clone()),
        source_effect_key: Some(request.source_effect_key.clone()),
        source_inquiry_key: None,
        distribution_execution_key: Some(distribution_execution_key),
        transport_attempt_key: None,
        idempotency_key: request.idempotency_key.clone(),
        deadline_unix_ms: request.deadline_unix_ms,
        maximum_result_bytes: request.maximum_result_bytes,
    }
}

fn actor_route_decision(assignment: &crate::ActorAssignment) -> RouteDecision {
    RouteDecision {
        route_member_key: assignment.owner_route_member_key.clone(),
        unit_key: assignment.placement_unit_key.clone(),
        unit_definition_revision: assignment.unit_definition_revision,
        replica_key: assignment.owner_replica_key.clone(),
        target_cell_key: assignment.owner_cell_key.clone(),
        target_cell_generation_key: assignment.owner_cell_generation_key.clone(),
        target_slice_key: assignment.owner_slice_key.clone(),
        target_chamber_key: assignment.owner_chamber_key.clone(),
        target_image_digest: assignment.owner_image_digest.clone(),
        target_image_epoch: assignment.owner_image_epoch,
        assignment_epoch: assignment.owner_replica_assignment_epoch,
        responsibility_kind: "task".to_owned(),
        responsibility_key: assignment.actor_object_key.clone(),
        lane: cadenza_chamber::ChamberLane::Business,
        valid_until_unix_ms: assignment.valid_until_unix_ms,
    }
}

impl PeerExecutionHandler for CellOrchestrator {
    fn execute_peer_delegation(
        &mut self,
        decision: &RouteDecision,
        request: &RouteDelegationRequest,
        distribution_execution_key: &str,
        transport_attempt_key: &str,
    ) -> DelegationOutcome {
        if deadline_expired(request.deadline_unix_ms).unwrap_or(true) {
            return delegation_failure(
                DelegationOutcomeKind::TransportFailed,
                "deadline_exceeded",
                "peer delegation deadline expired before target ingress",
                false,
            );
        }
        if let Err(rejection) = self.authority.validate_peer_target(decision) {
            return route_rejection(rejection);
        }
        let Some(mut control) = self.controls.remove(&decision.target_chamber_key) else {
            return delegation_failure(
                DelegationOutcomeKind::TransportFailed,
                "target_unavailable",
                "validated peer target omitted chamber control",
                false,
            );
        };
        let target_request = DelegationRequest {
            ingress_key: distribution_execution_key.to_owned(),
            task_key: request.target_key.clone(),
            context: request.context.clone(),
            initiating_subject: request.initiating_subject.clone(),
            runtime_principal: request.runtime_principal.clone(),
            trace_key: request.trace_key.clone(),
            creates_trace: false,
            source_graph_execution_key: Some(request.source_graph_execution_key.clone()),
            source_effect_key: Some(request.source_effect_key.clone()),
            source_inquiry_key: request.source_inquiry_key.clone(),
            distribution_execution_key: Some(distribution_execution_key.to_owned()),
            transport_attempt_key: Some(transport_attempt_key.to_owned()),
            idempotency_key: request.idempotency_key.clone(),
            deadline_unix_ms: request.deadline_unix_ms,
            maximum_result_bytes: request.maximum_result_bytes,
        };
        let outcome = control
            .delegate(target_request, self)
            .unwrap_or_else(|error| {
                delegation_failure(
                    DelegationOutcomeKind::ExecutionFailed,
                    "target_execution_failed",
                    &error.message,
                    true,
                )
            });
        self.controls
            .insert(decision.target_chamber_key.clone(), control);
        outcome
    }

    fn execute_peer_signal(
        &mut self,
        decision: &RouteDecision,
        request: &RouteSignalRequest,
        distribution_execution_key: &str,
        transport_attempt_key: &str,
    ) -> SignalOutcome {
        if deadline_expired(request.deadline_unix_ms).unwrap_or(true) {
            return signal_failure(
                "deadline_exceeded",
                "peer signal deadline expired before target ingress",
                false,
            );
        }
        if let Err(rejection) = self.authority.validate_peer_target(decision) {
            return signal_failure(
                route_rejection_code(rejection),
                "cell rejected the peer signal target",
                false,
            );
        }
        let Some(mut control) = self.controls.remove(&decision.target_chamber_key) else {
            return signal_failure(
                "target_unavailable",
                "validated peer signal target omitted chamber control",
                false,
            );
        };
        let target_request = SignalRequest {
            ingress_key: distribution_execution_key.to_owned(),
            signal: request.signal_key.clone(),
            context: request.context.clone(),
            initiating_subject: request.initiating_subject.clone(),
            runtime_principal: request.runtime_principal.clone(),
            trace_key: request.trace_key.clone(),
            creates_trace: false,
            source_graph_execution_key: Some(request.source_graph_execution_key.clone()),
            source_effect_key: Some(request.source_effect_key.clone()),
            source_signal_emission_key: Some(request.source_signal_emission_key.clone()),
            distribution_execution_key: Some(distribution_execution_key.to_owned()),
            transport_attempt_key: Some(transport_attempt_key.to_owned()),
            idempotency_key: request.idempotency_key.clone(),
            deadline_unix_ms: request.deadline_unix_ms,
        };
        let outcome = control
            .deliver_signal(target_request, true, self)
            .unwrap_or_else(|error| {
                signal_failure("target_execution_failed", &error.message, true)
            });
        self.controls
            .insert(decision.target_chamber_key.clone(), control);
        outcome
    }

    fn execute_peer_actor(
        &mut self,
        decision: &RouteDecision,
        request: &ActorOwnerDelegationRequest,
        distribution_execution_key: &str,
        transport_attempt_key: &str,
    ) -> DelegationOutcome {
        if deadline_expired(request.delegation.deadline_unix_ms).unwrap_or(true) {
            return delegation_failure(
                DelegationOutcomeKind::TransportFailed,
                "deadline_exceeded",
                "peer actor invocation expired before target ingress",
                false,
            );
        }
        let Some(coordinator) = self.actor_owner.as_ref() else {
            return delegation_failure(
                DelegationOutcomeKind::TransportFailed,
                "actor_authority_unavailable",
                "target Cell has no actor assignment authority",
                false,
            );
        };
        let route = match coordinator.resolve_digest(
            &request.residency_grant.actor_object_key,
            &request.residency_grant.actor_state_key_digest,
            &request.endpoint.source_task_key,
            &request.endpoint.source_task_version_key,
            match request.endpoint.access {
                cadenza_chamber::ActorEndpointAccess::Read => ActorInvocationAccess::Read,
                cadenza_chamber::ActorEndpointAccess::Write => {
                    ActorInvocationAccess::Write
                }
            },
            unix_millis().unwrap_or(0),
        ) {
            Ok(route) => route,
            Err(error) => {
                return delegation_failure(
                    DelegationOutcomeKind::RetryableReject,
                    "actor_authority_stale",
                    &error.message,
                    false,
                )
            }
        };
        if route.kind != ActorInvocationRouteKind::Local
            || route.residency_grant != request.residency_grant
            || route.endpoint != request.endpoint
            || route.assignment.owner_route_member_key != decision.route_member_key
            || route.assignment.owner_chamber_key != decision.target_chamber_key
        {
            return delegation_failure(
                DelegationOutcomeKind::Denied,
                "actor_authority_stale",
                "peer actor authority differs from the target Cell assignment",
                false,
            );
        }
        let Some(record) = self.authority.chambers().get(&decision.target_chamber_key)
        else {
            return delegation_failure(
                DelegationOutcomeKind::TransportFailed,
                "target_unavailable",
                "actor owner Chamber is unavailable",
                false,
            );
        };
        if record.state != ChamberServiceState::Ready
            || record.image_digest != decision.target_image_digest
            || record.image_epoch != decision.target_image_epoch
        {
            return delegation_failure(
                DelegationOutcomeKind::RetryableReject,
                "actor_authority_stale",
                "actor owner Chamber generation is stale",
                false,
            );
        }
        let Some(mut control) = self.controls.remove(&decision.target_chamber_key) else {
            return delegation_failure(
                DelegationOutcomeKind::TransportFailed,
                "target_unavailable",
                "actor owner Chamber control is unavailable",
                false,
            );
        };
        let mut governed = request.clone();
        governed.delegation.ingress_key = distribution_execution_key.to_owned();
        governed.delegation.distribution_execution_key =
            Some(distribution_execution_key.to_owned());
        governed.delegation.transport_attempt_key =
            Some(transport_attempt_key.to_owned());
        let outcome =
            control
                .delegate_actor_owner(governed, self)
                .unwrap_or_else(|error| {
                    delegation_failure(
                        DelegationOutcomeKind::ExecutionFailed,
                        "target_execution_failed",
                        &error.message,
                        true,
                    )
                });
        self.controls
            .insert(decision.target_chamber_key.clone(), control);
        outcome
    }
}

fn route_rejection(rejection: crate::RouteRejection) -> DelegationOutcome {
    let retryable = matches!(
        rejection,
        crate::RouteRejection::StaleRoute | crate::RouteRejection::TargetDraining
    );
    delegation_failure(
        if retryable {
            DelegationOutcomeKind::RetryableReject
        } else {
            DelegationOutcomeKind::Denied
        },
        route_rejection_code(rejection),
        "cell rejected the source-selected delegation route",
        false,
    )
}

fn route_rejection_code(rejection: crate::RouteRejection) -> &'static str {
    match rejection {
        crate::RouteRejection::CausalIdentityInvalid => "causal_identity_invalid",
        crate::RouteRejection::TargetDraining => "target_draining",
        crate::RouteRejection::StaleRoute => "stale_route",
        crate::RouteRejection::CrossGeneration => "cross_generation",
        crate::RouteRejection::SourceNotEligible => "source_not_eligible",
        crate::RouteRejection::StaleProjection => "stale_projection",
        crate::RouteRejection::UnknownTarget => "unknown_target",
        crate::RouteRejection::LayerViolation => "layer_violation",
    }
}

fn delegation_failure(
    outcome: DelegationOutcomeKind,
    code: &str,
    message: &str,
    execution_started: bool,
) -> DelegationOutcome {
    DelegationOutcome {
        outcome,
        execution_started,
        result: None,
        failure: Some(adapter_failure(code, message, execution_started)),
    }
}

fn signal_failure(code: &str, message: &str, execution_started: bool) -> SignalOutcome {
    SignalOutcome {
        accepted: false,
        execution_started,
        failure: Some(adapter_failure(code, message, execution_started)),
    }
}

fn adapter_failure(code: &str, message: &str, execution_started: bool) -> AdapterFailure {
    AdapterFailure {
        code: code.to_owned(),
        message: message.to_owned(),
        execution_started,
        details: None,
    }
}

fn deadline_expired(deadline_unix_ms: u64) -> Result<bool, ChamberError> {
    Ok(deadline_unix_ms <= unix_millis()?)
}

fn unix_millis() -> Result<u64, ChamberError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| {
            unavailable(format!("system clock is before Unix epoch: {error}"))
        })?;
    u64::try_from(now.as_millis())
        .map_err(|_| unavailable("system time exceeds route transport range"))
}

fn delegation_outcome_name(outcome: DelegationOutcomeKind) -> &'static str {
    match outcome {
        DelegationOutcomeKind::Fulfilled => "fulfilled",
        DelegationOutcomeKind::ExecutionFailed => "execution_failed",
        DelegationOutcomeKind::RetryableReject => "retryable_reject",
        DelegationOutcomeKind::Denied => "denied",
        DelegationOutcomeKind::TransportFailed => "transport_failed",
    }
}

fn distribution_identity_error(error: CellError) -> ChamberError {
    unavailable(format!(
        "distribution evidence custody failed: {}",
        error.message
    ))
}

fn actor_evidence_error(error: CellError) -> ChamberError {
    unavailable(format!("actor evidence custody failed: {}", error.message))
}

fn actor_persistence_error(error: CellError) -> ChamberError {
    ChamberError::new(
        match error.code {
            CellFailureCode::ActorAuthorityStale => ChamberFailureCode::AuthorityStale,
            CellFailureCode::ActorAuthorityUnavailable => {
                ChamberFailureCode::HostUnavailable
            }
            CellFailureCode::ActorConflict => ChamberFailureCode::ActorConflict,
            CellFailureCode::ActorStateInvalid => ChamberFailureCode::ActorStateInvalid,
            CellFailureCode::ActorPressureExceeded => {
                ChamberFailureCode::ActorPressureExceeded
            }
            _ => ChamberFailureCode::AdapterProtocolInvalid,
        },
        error.message,
    )
}

fn actor_failure_class(code: CellFailureCode) -> &'static str {
    match code {
        CellFailureCode::ActorAuthorityStale => "stale",
        CellFailureCode::ActorConflict => "conflict",
        CellFailureCode::ActorStateInvalid | CellFailureCode::ActorAuthorityInvalid => {
            "invalid_state"
        }
        CellFailureCode::ActorPressureExceeded
        | CellFailureCode::CustodyCapacityExceeded => "pressure",
        CellFailureCode::EvidenceIntegrityFailed => "evidence_custody",
        _ => "unavailable",
    }
}

fn unavailable(message: impl Into<String>) -> ChamberError {
    ChamberError::new(ChamberFailureCode::HostUnavailable, message)
}

impl CellOrchestrator {
    pub fn new(
        authority: HostMetaAuthority,
        peer_transport: Box<dyn PeerRouteTransport>,
        distribution_evidence: Arc<dyn DistributionExecutionEvidenceSink>,
    ) -> Self {
        Self {
            authority,
            controls: BTreeMap::new(),
            peer_transport,
            distribution_evidence,
            actor_owner: None,
            actor_persistence: None,
            actor_drains: BTreeSet::new(),
            actor_evidence: Arc::new(DiscardActorLifecycleEvidence),
        }
    }

    pub fn install_actor_owner_resolver(
        &mut self,
        resolver: Box<dyn ActorOwnerResolver>,
    ) -> Result<(), CellError> {
        self.actor_owner = Some(ActorOwnerCoordinator::new(
            self.authority.generation().clone(),
            resolver,
        )?);
        Ok(())
    }

    pub fn install_actor_state_persistence(
        &mut self,
        provider: Box<dyn ActorStatePersistenceProvider>,
    ) {
        self.actor_persistence = Some(provider);
    }

    pub fn install_actor_lifecycle_evidence_sink(
        &mut self,
        sink: Arc<dyn ActorLifecycleEvidenceSink>,
    ) {
        self.actor_evidence = sink;
    }

    fn actor_invocation_evidence(
        &self,
        event_type: &str,
        execution_path: &str,
        outcome: &str,
        request: &ActorTransportRequest,
        actor_state_key_digest: &str,
    ) -> Result<ActorLifecycleEvidence, ChamberError> {
        let mut evidence =
            self.empty_actor_evidence(event_type, execution_path, outcome)?;
        evidence.actor_object_key = Some(request.actor_object_key.clone());
        evidence.actor_state_key_digest = Some(actor_state_key_digest.to_owned());
        evidence.trace_key = Some(request.trace_key.clone());
        evidence.graph_execution_key = Some(request.source_graph_execution_key.clone());
        evidence.task_execution_key = Some(request.source_effect_key.clone());
        Ok(evidence)
    }

    fn actor_persistence_evidence(
        &self,
        event_type: &str,
        outcome: &str,
        authority: &cadenza_chamber::ActorResidencyGrant,
        execution: &cadenza_chamber::ActorExecutionAncestry,
    ) -> Result<ActorLifecycleEvidence, ChamberError> {
        let mut evidence =
            self.empty_actor_evidence(event_type, "persistence", outcome)?;
        evidence.actor_object_key = Some(authority.actor_object_key.clone());
        evidence.actor_state_key_digest = Some(authority.actor_state_key_digest.clone());
        evidence.actor_assignment_epoch = Some(authority.actor_assignment_epoch);
        evidence.trace_key = Some(execution.trace_key.clone());
        evidence.graph_execution_key = Some(execution.graph_execution_key.clone());
        evidence.task_execution_key = Some(execution.task_execution_key.clone());
        evidence.owner_chamber_key = Some(authority.owner_chamber_key.clone());
        evidence.owner_image_digest = Some(authority.owner_image_digest.clone());
        evidence.owner_image_epoch = Some(authority.owner_image_epoch);
        Ok(evidence)
    }

    fn record_actor_route_evidence(
        &self,
        request: &ActorTransportRequest,
        actor_state_key_digest: &str,
        route: &ActorInvocationRoute,
    ) -> Result<(), ChamberError> {
        let path = match route.kind {
            ActorInvocationRouteKind::Local => "local",
            ActorInvocationRouteKind::Remote => "remote",
        };
        let (event_type, outcome) = match route.assignment.outcome {
            crate::ActorAssignmentOutcome::Created => ("assignment_created", "created"),
            crate::ActorAssignmentOutcome::Continued => {
                ("assignment_continued", "continued")
            }
        };
        let endpoint_digest = cadenza_chamber::canonical_sha256(
            &serde_json::to_value(&route.endpoint).map_err(|_| {
                unavailable("actor endpoint provenance is not serializable")
            })?,
        )
        .map_err(|_| unavailable("actor endpoint provenance is not canonical"))?;
        for (event_type, outcome) in
            [(event_type, outcome), ("invocation_routed", "accepted")]
        {
            let mut evidence = self.actor_invocation_evidence(
                event_type,
                path,
                outcome,
                request,
                actor_state_key_digest,
            )?;
            evidence.actor_assignment_epoch =
                Some(route.assignment.actor_assignment_epoch);
            evidence.owner_chamber_key = Some(route.assignment.owner_chamber_key.clone());
            evidence.owner_image_digest =
                Some(route.assignment.owner_image_digest.clone());
            evidence.owner_image_epoch = Some(route.assignment.owner_image_epoch);
            evidence.endpoint_provenance_digest = Some(endpoint_digest.clone());
            self.record_actor_evidence(evidence)?;
        }
        Ok(())
    }

    fn empty_actor_evidence(
        &self,
        event_type: &str,
        execution_path: &str,
        outcome: &str,
    ) -> Result<ActorLifecycleEvidence, ChamberError> {
        Ok(ActorLifecycleEvidence {
            contract: crate::ACTOR_LIFECYCLE_EVIDENCE_CONTRACT.to_owned(),
            version: crate::ACTOR_LIFECYCLE_EVIDENCE_VERSION.to_owned(),
            observed_at_unix_ms: unix_millis()?,
            event_type: event_type.to_owned(),
            environment_key: self.authority.generation().environment_key.clone(),
            cell_key: self.authority.generation().cell_key.clone(),
            cell_generation_key: self.authority.generation().cell_generation_key.clone(),
            actor_object_key: None,
            actor_state_key_digest: None,
            actor_assignment_epoch: None,
            trace_key: None,
            graph_execution_key: None,
            task_execution_key: None,
            actor_mutation_key: None,
            expected_state_version: None,
            committed_state_version: None,
            state_digest: None,
            result_digest: None,
            owner_chamber_key: None,
            owner_image_digest: None,
            owner_image_epoch: None,
            endpoint_provenance_digest: None,
            execution_path: execution_path.to_owned(),
            affected_assignment_count: None,
            outcome: outcome.to_owned(),
            failure_class: None,
            evidence_digest: String::new(),
        })
    }

    fn record_actor_evidence(
        &self,
        evidence: ActorLifecycleEvidence,
    ) -> Result<(), ChamberError> {
        let evidence = evidence.seal().map_err(actor_evidence_error)?;
        self.actor_evidence
            .append_actor_lifecycle_evidence(&evidence)
            .map_err(actor_evidence_error)
    }

    fn validate_actor_persistence_authority(
        &self,
        authority: &cadenza_chamber::ActorResidencyGrant,
    ) -> Result<(), ChamberError> {
        let generation = self.authority.generation();
        if authority.environment_key != generation.environment_key
            || authority.owner_cell_key != generation.cell_key
            || authority.owner_cell_generation_key != generation.cell_generation_key
        {
            return Err(ChamberError::new(
                ChamberFailureCode::AuthorityStale,
                "actor persistence authority names a foreign or stale Cell generation",
            ));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn record_delegation_distribution(
        &self,
        decision: &RouteDecision,
        request: &RouteDelegationRequest,
        distribution_execution_key: &str,
        phase: &str,
        outcome: &str,
        execution_started: bool,
        failure_code: Option<&str>,
    ) -> Result<(), ChamberError> {
        self.record_distribution(DistributionExecutionEvidence {
            contract: DISTRIBUTION_EVIDENCE_CONTRACT.to_owned(),
            version: DISTRIBUTION_EVIDENCE_VERSION.to_owned(),
            observed_at_unix_ms: unix_millis()?,
            phase: phase.to_owned(),
            environment_key: self.authority.generation().environment_key.clone(),
            cell_key: self.authority.generation().cell_key.clone(),
            cell_generation_key: self.authority.generation().cell_generation_key.clone(),
            trace_key: request.trace_key.clone(),
            source_graph_execution_key: request.source_graph_execution_key.clone(),
            source_effect_key: request.source_effect_key.clone(),
            source_signal_emission_key: None,
            source_inquiry_key: request.source_inquiry_key.clone(),
            distribution_execution_key: distribution_execution_key.to_owned(),
            route_member_key: decision.route_member_key.clone(),
            target_cell_key: decision.target_cell_key.clone(),
            target_cell_generation_key: decision.target_cell_generation_key.clone(),
            target_chamber_key: decision.target_chamber_key.clone(),
            operation: "delegate".to_owned(),
            outcome: outcome.to_owned(),
            execution_started,
            failure_code: failure_code.map(str::to_owned),
            evidence_digest: String::new(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn record_signal_distribution(
        &self,
        decision: &RouteDecision,
        request: &RouteSignalRequest,
        distribution_execution_key: &str,
        phase: &str,
        outcome: &str,
        execution_started: bool,
        failure_code: Option<&str>,
    ) -> Result<(), ChamberError> {
        self.record_distribution(DistributionExecutionEvidence {
            contract: DISTRIBUTION_EVIDENCE_CONTRACT.to_owned(),
            version: DISTRIBUTION_EVIDENCE_VERSION.to_owned(),
            observed_at_unix_ms: unix_millis()?,
            phase: phase.to_owned(),
            environment_key: self.authority.generation().environment_key.clone(),
            cell_key: self.authority.generation().cell_key.clone(),
            cell_generation_key: self.authority.generation().cell_generation_key.clone(),
            trace_key: request.trace_key.clone(),
            source_graph_execution_key: request.source_graph_execution_key.clone(),
            source_effect_key: request.source_effect_key.clone(),
            source_signal_emission_key: Some(request.source_signal_emission_key.clone()),
            source_inquiry_key: None,
            distribution_execution_key: distribution_execution_key.to_owned(),
            route_member_key: decision.route_member_key.clone(),
            target_cell_key: decision.target_cell_key.clone(),
            target_cell_generation_key: decision.target_cell_generation_key.clone(),
            target_chamber_key: decision.target_chamber_key.clone(),
            operation: "signal".to_owned(),
            outcome: outcome.to_owned(),
            execution_started,
            failure_code: failure_code.map(str::to_owned),
            evidence_digest: String::new(),
        })
    }

    fn record_distribution(
        &self,
        mut evidence: DistributionExecutionEvidence,
    ) -> Result<(), ChamberError> {
        let mut value = serde_json::to_value(&evidence)
            .map_err(|_| unavailable("distribution evidence cannot be encoded"))?;
        value
            .as_object_mut()
            .expect("distribution evidence is an object")
            .remove("evidence_digest");
        evidence.evidence_digest = cadenza_chamber::canonical_sha256(&value)
            .map_err(|_| unavailable("distribution evidence is not canonical"))?;
        self.distribution_evidence
            .append_distribution_execution_evidence(&evidence)
            .map_err(distribution_identity_error)
    }

    pub fn authority(&self) -> &HostMetaAuthority {
        &self.authority
    }

    pub fn register_ready(
        &mut self,
        record: ChamberRecord,
        control: Box<dyn ChamberControl>,
    ) -> Result<(), CellError> {
        self.register_ready_unprojected(record, control)?;
        self.publish_required_projections()
    }

    pub fn register_ready_unprojected(
        &mut self,
        record: ChamberRecord,
        control: Box<dyn ChamberControl>,
    ) -> Result<(), CellError> {
        if record.state != ChamberServiceState::Starting {
            return Err(invalid(
                "new chamber registration must begin in starting state",
            ));
        }
        let chamber_key = record.chamber_key.clone();
        self.authority.register_chamber(record)?;
        if self.controls.insert(chamber_key.clone(), control).is_some() {
            return Err(invalid("chamber control identity is already registered"));
        }
        self.authority
            .transition_chamber(&chamber_key, ChamberServiceState::Ready)?;
        Ok(())
    }

    pub fn apply_required_projections(&mut self) -> Result<(), CellError> {
        self.publish_required_projections()
    }

    pub fn install_convergence_routes(
        &mut self,
        kind: RouteInstallKind,
        route_epoch: u64,
        groups: Vec<ConvergenceRouteGroup>,
    ) -> Result<(), CellError> {
        if route_epoch == 0 {
            return Err(invalid("convergence route epoch must be positive"));
        }
        let mut bindings = BTreeMap::new();
        let mut signal_routes = BTreeMap::<String, Vec<DirectRouteGroup>>::new();
        let mut target_routes = BTreeMap::<String, DirectRouteGroup>::new();
        for group in groups {
            let mut by_slice = BTreeMap::<String, Vec<String>>::new();
            for member in group.members {
                let key = member.route_member_key.clone();
                let binding = RouteMemberBinding {
                    route_member_key: key.clone(),
                    unit_key: member.unit_key,
                    unit_definition_revision: member.unit_definition_revision,
                    replica_key: member.replica_key,
                    target_cell_key: member.cell_key,
                    target_cell_generation_key: member.cell_generation_key,
                    target_slice_key: member.slice_key.clone(),
                    target_chamber_key: member.member_chamber_key,
                    target_image_digest: member.image_digest,
                    target_image_epoch: member.image_epoch,
                    assignment_epoch: member.assignment_epoch,
                    responsibility_kind: group.responsibility_kind.clone(),
                    responsibility_key: group.responsibility_key.clone(),
                    lane: member.lane,
                    valid_until_unix_ms: member.valid_until_unix_ms,
                };
                if bindings.insert(key.clone(), binding).is_some() {
                    return Err(invalid(
                        "convergence route catalog duplicates a route-member key",
                    ));
                }
                by_slice.entry(member.slice_key).or_default().push(key);
            }
            for candidates in by_slice.values_mut() {
                candidates.sort();
            }
            match group.responsibility_kind.as_str() {
                "task" => {
                    if by_slice.len() != 1 {
                        return Err(invalid(
                            "task convergence route must resolve to exactly one slice",
                        ));
                    }
                    let candidates = by_slice
                        .into_values()
                        .next()
                        .expect("task route has one validated slice");
                    let route = convergence_direct_route(
                        "task",
                        &group.responsibility_key,
                        None,
                        candidates,
                        route_epoch,
                    )?;
                    if target_routes
                        .insert(group.responsibility_key, route)
                        .is_some()
                    {
                        return Err(invalid(
                            "convergence route catalog duplicates a task responsibility",
                        ));
                    }
                }
                "signal" => {
                    let mut routes = Vec::with_capacity(by_slice.len());
                    for (slice_key, candidates) in by_slice {
                        routes.push(convergence_direct_route(
                            "signal",
                            &group.responsibility_key,
                            Some(&slice_key),
                            candidates,
                            route_epoch,
                        )?);
                    }
                    routes.sort_by(|left, right| {
                        left.route_group_key.cmp(&right.route_group_key)
                    });
                    if signal_routes
                        .insert(group.responsibility_key, routes)
                        .is_some()
                    {
                        return Err(invalid(
                            "convergence route catalog duplicates a signal responsibility",
                        ));
                    }
                }
                _ => {
                    return Err(invalid(
                        "convergence route responsibility kind is unsupported",
                    ))
                }
            }
        }
        match kind {
            RouteInstallKind::FullReplacement => {
                let mut staged = self.authority.clone();
                staged.replace_route_catalog(bindings, signal_routes, target_routes)?;
                self.install_staged_authority(staged)
            }
            RouteInstallKind::ValidityOnly => {
                let mut staged = self.authority.clone();
                staged.refresh_route_catalog_validity(bindings)?;
                self.authority = staged;
                Ok(())
            }
        }
    }

    pub fn drain_chamber(&mut self, chamber_key: &str) -> Result<(), CellError> {
        match self
            .authority
            .chambers()
            .get(chamber_key)
            .map(|record| record.state)
        {
            Some(ChamberServiceState::Ready) => {
                self.authority
                    .transition_chamber(chamber_key, ChamberServiceState::Draining)?;
                self.publish_required_projections()?;
                self.control_mut(chamber_key)?.drain()?;
            }
            Some(ChamberServiceState::Draining) => {}
            _ => return Err(invalid("only a ready or draining chamber can drain")),
        }
        self.complete_actor_drain(chamber_key)
    }

    pub fn stop_chamber(&mut self, chamber_key: &str) -> Result<(), CellError> {
        self.complete_actor_drain(chamber_key)?;
        let mut control = self
            .controls
            .remove(chamber_key)
            .ok_or_else(|| invalid("stopped chamber omitted process control"))?;
        if let Err(error) = control.stop() {
            self.controls.insert(chamber_key.to_owned(), control);
            return Err(error);
        }
        self.authority
            .transition_chamber(chamber_key, ChamberServiceState::Stopped)?;
        self.actor_drains.remove(chamber_key);
        self.publish_required_projections()
    }

    pub fn bind_route_member(
        &mut self,
        binding: RouteMemberBinding,
    ) -> Result<(), CellError> {
        self.authority.bind_route_member(binding)?;
        self.publish_required_projections()
    }

    pub fn refresh_target_route<R: DistributionAuthorityReader>(
        &mut self,
        reader: &R,
        target_key: &str,
        route_group_key: &str,
        selection: cadenza_chamber::RouteSelection,
        route_epoch: u64,
    ) -> Result<(), CellError> {
        let members = reader.read_route_members(
            &self.authority.generation().environment_key,
            "task",
            target_key,
            route_epoch,
        )?;
        if members.is_empty() {
            return Err(invalid("target has no current authoritative route members"));
        }
        let mut bindings = members
            .into_iter()
            .map(RouteMemberBinding::from)
            .collect::<Vec<_>>();
        bindings
            .sort_by(|left, right| left.route_member_key.cmp(&right.route_member_key));
        if bindings
            .windows(2)
            .any(|pair| pair[0].route_member_key == pair[1].route_member_key)
            || bindings
                .iter()
                .any(|binding| binding.target_slice_key != bindings[0].target_slice_key)
        {
            return Err(invalid(
                "target route authority is duplicate or has ambiguous slice ownership",
            ));
        }
        let candidates = bindings
            .iter()
            .map(|binding| binding.route_member_key.clone())
            .collect();
        let mut staged = self.authority.clone();
        for binding in bindings {
            staged.bind_route_member(binding)?;
        }
        staged.set_target_route(
            target_key,
            DirectRouteGroup {
                route_group_key: route_group_key.to_owned(),
                candidate_route_member_keys: candidates,
                selection,
                route_epoch,
            },
        )?;
        staged.prune_unreferenced_route_members()?;
        self.install_staged_authority(staged)
    }

    pub fn refresh_signal_routes<R: DistributionAuthorityReader>(
        &mut self,
        reader: &R,
        signal_key: &str,
        route_group_prefix: &str,
        selection: cadenza_chamber::RouteSelection,
        route_epoch: u64,
    ) -> Result<(), CellError> {
        let members = reader.read_route_members(
            &self.authority.generation().environment_key,
            "signal",
            signal_key,
            route_epoch,
        )?;
        let mut by_slice = BTreeMap::<String, Vec<RouteMemberBinding>>::new();
        for member in members {
            let binding = RouteMemberBinding::from(member);
            by_slice
                .entry(binding.target_slice_key.clone())
                .or_default()
                .push(binding);
        }
        if by_slice.is_empty() {
            return Err(invalid("signal has no current authoritative route members"));
        }
        let mut staged = self.authority.clone();
        let mut groups = Vec::with_capacity(by_slice.len());
        for (slice_key, mut bindings) in by_slice {
            bindings.sort_by(|left, right| {
                left.route_member_key.cmp(&right.route_member_key)
            });
            if bindings
                .windows(2)
                .any(|pair| pair[0].route_member_key == pair[1].route_member_key)
            {
                return Err(invalid("signal route authority contains duplicate members"));
            }
            let candidates = bindings
                .iter()
                .map(|binding| binding.route_member_key.clone())
                .collect();
            for binding in bindings {
                staged.bind_route_member(binding)?;
            }
            groups.push(DirectRouteGroup {
                route_group_key: format!("{route_group_prefix}.{slice_key}"),
                candidate_route_member_keys: candidates,
                selection,
                route_epoch,
            });
        }
        groups.sort_by(|left, right| left.route_group_key.cmp(&right.route_group_key));
        staged.replace_signal_routes(signal_key, groups)?;
        staged.prune_unreferenced_route_members()?;
        self.install_staged_authority(staged)
    }

    pub fn replace_signal_routes(
        &mut self,
        signal_key: &str,
        groups: Vec<DirectRouteGroup>,
    ) -> Result<(), CellError> {
        self.authority.replace_signal_routes(signal_key, groups)?;
        self.publish_required_projections()
    }

    pub fn set_target_route(
        &mut self,
        target_key: &str,
        group: DirectRouteGroup,
    ) -> Result<(), CellError> {
        self.authority.set_target_route(target_key, group)?;
        self.publish_required_projections()
    }

    fn install_staged_authority(
        &mut self,
        staged: HostMetaAuthority,
    ) -> Result<(), CellError> {
        let previous = std::mem::replace(&mut self.authority, staged);
        if let Err(error) = self.publish_required_projections() {
            self.authority = previous;
            let _ = self.publish_required_projections();
            return Err(error);
        }
        Ok(())
    }

    pub fn delegate_to_chamber(
        &mut self,
        chamber_key: &str,
        request: DelegationRequest,
    ) -> Result<DelegationOutcome, CellError> {
        if !self.authority.is_execution_eligible(chamber_key) {
            return Err(invalid(
                "delegation ingress requires a projection-eligible chamber",
            ));
        }
        let mut control = self
            .controls
            .remove(chamber_key)
            .ok_or_else(|| invalid("eligible chamber omitted process control"))?;
        let outcome = control.delegate(request, self);
        self.controls.insert(chamber_key.to_owned(), control);
        outcome
    }

    pub fn deliver_reconciliation_stem_signal(
        &mut self,
        request: SignalRequest,
    ) -> Result<SignalOutcome, CellError> {
        const STEM_SLICE: &str = "slice.meta.reconciliation-stem.v0";
        const SUPPORT_SLICE: &str = "slice.authority-access.v0";
        const STEM_REPLICA: &str = "replica.meta.reconciliation-stem.0001";
        if !matches!(
            request.signal.as_str(),
            "cadenza.reconciliation.authority_changed"
                | "cadenza.reconciliation.safety_tick"
        ) {
            return Err(invalid("host stem ingress accepts only fixed wake signals"));
        }
        let sources = self
            .authority
            .chambers()
            .values()
            .filter(|record| {
                record.source_slice_key == STEM_SLICE
                    && record.replica_key == STEM_REPLICA
                    && record.lane == cadenza_chamber::ChamberLane::TrustedControl
                    && record.state == ChamberServiceState::Ready
                    && record
                        .observed_signal_keys
                        .iter()
                        .any(|signal| signal == &request.signal)
                    && record
                        .support_slice_keys
                        .iter()
                        .any(|slice| slice == SUPPORT_SLICE)
            })
            .map(|record| record.chamber_key.clone())
            .collect::<Vec<_>>();
        let support_count = self
            .authority
            .chambers()
            .values()
            .filter(|record| {
                record.source_slice_key == SUPPORT_SLICE
                    && record.replica_key == STEM_REPLICA
                    && record.lane == cadenza_chamber::ChamberLane::TrustedControl
                    && record.state == ChamberServiceState::Ready
            })
            .count();
        if sources.len() != 1 || support_count != 1 {
            return Err(invalid(
                "exact reconciliation stem source and support members are not ready",
            ));
        }
        let chamber_key = &sources[0];
        if !self.authority.is_execution_eligible(chamber_key) {
            return Err(invalid(
                "reconciliation stem source is not projection eligible",
            ));
        }
        let mut control = self
            .controls
            .remove(chamber_key)
            .ok_or_else(|| invalid("ready stem source omitted process control"))?;
        let outcome = control.deliver_signal(request, true, self);
        self.controls.insert(chamber_key.clone(), control);
        outcome
    }

    pub fn replace_chamber(
        &mut self,
        predecessor_chamber_key: &str,
        successor: ChamberRecord,
        successor_control: Box<dyn ChamberControl>,
    ) -> Result<(), CellError> {
        let successor_chamber_key = successor.chamber_key.clone();
        self.register_ready(successor, successor_control)?;
        self.authority
            .replace_chamber_routes(predecessor_chamber_key, &successor_chamber_key)?;
        if let Err(error) = self.publish_required_projections() {
            let _ = self
                .authority
                .replace_chamber_routes(&successor_chamber_key, predecessor_chamber_key);
            let _ = self.publish_required_projections();
            let _ = self
                .authority
                .transition_chamber(&successor_chamber_key, ChamberServiceState::Failed);
            return Err(error);
        }

        self.authority
            .transition_chamber(predecessor_chamber_key, ChamberServiceState::Draining)?;
        self.publish_required_projections()?;
        self.control_mut(predecessor_chamber_key)?.drain()?;
        self.complete_actor_drain(predecessor_chamber_key)?;
        self.control_mut(predecessor_chamber_key)?.stop()?;
        self.authority
            .transition_chamber(predecessor_chamber_key, ChamberServiceState::Stopped)?;
        self.publish_required_projections()?;
        Ok(())
    }

    pub fn stop_all(&mut self) -> Result<(), CellError> {
        let chamber_keys = self.controls.keys().cloned().collect::<Vec<_>>();
        for chamber_key in &chamber_keys {
            if self
                .authority
                .chambers()
                .get(chamber_key)
                .is_some_and(|record| record.state == ChamberServiceState::Ready)
            {
                self.authority
                    .transition_chamber(chamber_key, ChamberServiceState::Draining)?;
                self.control_mut(chamber_key)?.drain()?;
                self.complete_actor_drain(chamber_key)?;
            }
        }
        for chamber_key in chamber_keys {
            let state = self
                .authority
                .chambers()
                .get(&chamber_key)
                .map(|record| record.state);
            if matches!(
                state,
                Some(ChamberServiceState::Draining | ChamberServiceState::Failed)
            ) {
                self.complete_actor_drain(&chamber_key)?;
                self.control_mut(&chamber_key)?.stop()?;
                self.authority
                    .transition_chamber(&chamber_key, ChamberServiceState::Stopped)?;
            }
        }
        Ok(())
    }

    fn complete_actor_drain(&mut self, chamber_key: &str) -> Result<(), CellError> {
        if self.actor_drains.contains(chamber_key) || self.actor_owner.is_none() {
            return Ok(());
        }
        let record = self
            .authority
            .chambers()
            .get(chamber_key)
            .cloned()
            .ok_or_else(|| invalid("actor drain names an unknown chamber"))?;
        if !matches!(
            record.state,
            ChamberServiceState::Draining | ChamberServiceState::Failed
        ) {
            return Err(invalid(
                "actor assignments can be relinquished only after chamber fencing",
            ));
        }
        let result = self
            .actor_owner
            .as_ref()
            .expect("actor owner presence was checked")
            .relinquish(
                chamber_key,
                &record.image_digest,
                record.image_epoch,
                unix_millis().map_err(|error| invalid(error.message))?,
            )?;
        let evidence = ActorLifecycleEvidence {
            contract: crate::ACTOR_LIFECYCLE_EVIDENCE_CONTRACT.to_owned(),
            version: crate::ACTOR_LIFECYCLE_EVIDENCE_VERSION.to_owned(),
            observed_at_unix_ms: result.relinquished_at_unix_ms,
            event_type: "assignment_relinquished".to_owned(),
            environment_key: result.environment_key,
            cell_key: result.owner_cell_key,
            cell_generation_key: result.owner_cell_generation_key,
            actor_object_key: None,
            actor_state_key_digest: None,
            actor_assignment_epoch: None,
            trace_key: None,
            graph_execution_key: None,
            task_execution_key: None,
            actor_mutation_key: None,
            expected_state_version: None,
            committed_state_version: None,
            state_digest: None,
            result_digest: None,
            owner_chamber_key: Some(result.owner_chamber_key),
            owner_image_digest: Some(result.owner_image_digest),
            owner_image_epoch: Some(result.owner_image_epoch),
            endpoint_provenance_digest: None,
            execution_path: "drain".to_owned(),
            affected_assignment_count: Some(result.relinquished_assignment_count),
            outcome: "relinquished".to_owned(),
            failure_class: None,
            evidence_digest: String::new(),
        }
        .seal()?;
        self.actor_evidence
            .append_actor_lifecycle_evidence(&evidence)?;
        self.actor_drains.insert(chamber_key.to_owned());
        Ok(())
    }

    fn publish_required_projections(&mut self) -> Result<(), CellError> {
        let chamber_keys = self.authority.chambers_requiring_projection();
        for chamber_key in chamber_keys {
            let projection = self.authority.publish_projection(&chamber_key)?;
            let acknowledgement = self
                .control_mut(&chamber_key)?
                .apply_projection(projection)?;
            self.authority.acknowledge_projection(acknowledgement)?;
        }
        Ok(())
    }

    fn control_mut(
        &mut self,
        chamber_key: &str,
    ) -> Result<&mut (dyn ChamberControl + '_), CellError> {
        match self.controls.get_mut(chamber_key) {
            Some(control) => Ok(control.as_mut()),
            None => Err(invalid("host authority omitted chamber process control")),
        }
    }
}

fn convergence_direct_route(
    kind: &str,
    responsibility_key: &str,
    slice_key: Option<&str>,
    candidates: Vec<String>,
    route_epoch: u64,
) -> Result<DirectRouteGroup, CellError> {
    if candidates.is_empty() {
        return Err(invalid("convergence direct route has no candidates"));
    }
    let digest = cadenza_chamber::canonical_sha256(&serde_json::json!({
        "kind": kind,
        "responsibility_key": responsibility_key,
        "slice_key": slice_key,
    }))
    .map_err(|_| invalid("convergence route-group identity is not canonical"))?;
    let suffix = digest
        .strip_prefix("sha256:")
        .ok_or_else(|| invalid("convergence route-group digest is invalid"))?;
    Ok(DirectRouteGroup {
        route_group_key: format!("route.group.{}", &suffix[..40]),
        selection: if candidates.len() == 1 {
            cadenza_chamber::RouteSelection::SingleFixed
        } else {
            cadenza_chamber::RouteSelection::RoundRobin
        },
        candidate_route_member_keys: candidates,
        route_epoch,
    })
}

fn invalid(message: impl Into<String>) -> CellError {
    CellError::new(CellFailureCode::LifecycleInvalid, message)
}
