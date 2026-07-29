use std::collections::BTreeSet;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use cadenza_chamber::{
    runtime_support_digest, ActivationAuthority, ActivationAuthorityProof,
    ActivationAuthorityReader, ActivationEnvelope, ArtifactResolver,
    AuthorityAccessBroker, BootstrapKeyResolution, CanonicalFrameTransport,
    CapabilityMount, CapabilityProvider, ChamberError, ChamberEvidence,
    ChamberFailureCode, ChamberLane, ContainmentAttestation, ContainmentProvider,
    CurrentActivationAssignment, EvidenceKind, EvidenceSink, ExecutionCustodyCommand,
    ExecutionCustodyMessage, ResolvedArtifact, RuntimeComponentDigests,
    RuntimeComponentProvider, TrustResolver, EXECUTION_CUSTODY_PROTOCOL,
    EXECUTION_CUSTODY_VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    build_source_isolated_plan, build_trusted_control_plan, ActorLifecycleEvidence,
    ArtifactIdentity, CellAuthoritySession, CellError, CellFailureCode,
    CellGenerationIdentity, CellIdentity, CellTransportIdentity, ChamberClient,
    ChamberRecord, ChamberServiceState, ContainmentLimits, ContainmentPlanRequest,
    DesiredMember, DistributionCell, DistributionExecutionEvidence, Ed25519CellSigner,
    EvidenceJournal, EvidenceRecordCandidate, ExecutionEvidenceCapabilityProvider,
    LauncherClient, LauncherReceipt, ManagedChamberClient, PeerTransportEvidence,
    PostgresActivationReader, PostgresAuthorityBroker, PostgresExecutionEvidenceLedger,
    PostgresReconciliationControl, ReconciliationControlProvider, ReplicaMemberResidency,
    ResidencyAttestation, RuntimeSliceProjection,
    MAXIMUM_CHAMBER_CONTAINMENT_LIFETIME_MS,
};

pub(crate) fn valid_chamber_containment_lifetime_ms(value: u64) -> bool {
    value > 0 && value <= MAXIMUM_CHAMBER_CONTAINMENT_LIFETIME_MS
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CellHostMemberActivation {
    pub replica_key: String,
    pub envelope: ActivationEnvelope,
    pub artifact: ResolvedArtifact,
    pub runtime_components: RuntimeComponentDigests,
    pub root_public_key: BootstrapKeyResolution,
    pub issuer_public_key: Option<BootstrapKeyResolution>,
    #[serde(default)]
    pub capability_mounts: Vec<CapabilityMount>,
    pub containment: CellHostMemberContainment,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CellHostMemberContainment {
    pub runsc_digest: String,
    pub runsc_platform: String,
    pub rootfs_digest: String,
    pub limits: ContainmentLimits,
    pub issued_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CellHostRuntimeContainment {
    pub runsc_digest: String,
    pub runsc_platform: String,
    pub rootfs_digest: String,
    pub limits: ContainmentLimits,
    pub maximum_lifetime_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CellHostObservation {
    Distribution {
        evidence: DistributionExecutionEvidence,
    },
    PeerTransport {
        evidence: PeerTransportEvidence,
    },
    Actor {
        evidence: ActorLifecycleEvidence,
    },
    Launcher {
        chamber_key: String,
        receipt: LauncherReceipt,
    },
    Chamber {
        chamber_key: String,
        evidence: ChamberEvidence,
    },
}

pub struct JournalHostObservationSink {
    journal: Arc<Mutex<EvidenceJournal>>,
}

impl JournalHostObservationSink {
    pub fn new(journal: Arc<Mutex<EvidenceJournal>>) -> Self {
        Self { journal }
    }

    pub fn append(&self, observation: &CellHostObservation) -> Result<(), CellError> {
        self.append_with_processing_eligibility(observation, true)
    }

    fn append_with_processing_eligibility(
        &self,
        observation: &CellHostObservation,
        processing_eligible: bool,
    ) -> Result<(), CellError> {
        let value = serde_json::to_value(observation)
            .map_err(|_| invalid("host observation is not serializable"))?;
        let observed_at_unix_ms = match observation {
            CellHostObservation::Distribution { evidence } => {
                evidence.observed_at_unix_ms
            }
            CellHostObservation::PeerTransport { evidence } => {
                evidence.observed_at_unix_ms
            }
            CellHostObservation::Actor { evidence } => evidence.observed_at_unix_ms,
            CellHostObservation::Launcher { receipt, .. } => receipt.launched_at_unix_ms,
            CellHostObservation::Chamber { .. } => now_unix_ms()?,
        };
        let observation_digest = cadenza_chamber::canonical_sha256(&value)
            .map_err(|_| invalid("host observation is not canonical"))?;
        let evidence_key = crate::journal::derive_evidence_key(&serde_json::json!({
            "observation_digest": observation_digest,
            "observed_at_unix_ms": observed_at_unix_ms
        }))?;
        let candidate = match observation {
            CellHostObservation::Distribution { evidence } => EvidenceRecordCandidate {
                evidence_key,
                event_type: format!("distribution.{}", evidence.phase),
                observation_basis: "cell_observed".to_owned(),
                observed_at_unix_ms,
                reporting_source: None,
                source_key: format!(
                    "distribution:{}",
                    evidence.distribution_execution_key
                ),
                chamber_key: None,
                chamber_image_epoch: None,
                source_sequence: Some(distribution_source_sequence(&evidence.phase)?),
                execution: serde_json::json!({
                    "trace_key": evidence.trace_key,
                    "distribution_execution_key": evidence.distribution_execution_key,
                    "source_graph_execution_key": evidence.source_graph_execution_key,
                    "source_effect_key": evidence.source_effect_key,
                    "source_signal_emission_key": evidence.source_signal_emission_key,
                    "source_inquiry_key": evidence.source_inquiry_key
                }),
                causes: vec![serde_json::json!({
                    "kind": if evidence.operation == "signal" {
                        "signal_emission"
                    } else {
                        "task_execution"
                    },
                    "key": evidence.source_effect_key
                })],
                authority: serde_json::json!({
                    "route_member_key": evidence.route_member_key,
                    "target_cell_key": evidence.target_cell_key,
                    "target_cell_generation_key": evidence.target_cell_generation_key,
                    "target_chamber_key": evidence.target_chamber_key,
                    "operation": evidence.operation
                }),
                outcome: evidence.outcome.clone(),
                commitments: serde_json::json!({
                    "observation_digest": observation_digest,
                    "distribution_evidence_digest": evidence.evidence_digest
                }),
            },
            CellHostObservation::PeerTransport { evidence } => EvidenceRecordCandidate {
                evidence_key,
                event_type: format!("transport.{}", evidence.phase),
                observation_basis: "cell_observed".to_owned(),
                observed_at_unix_ms,
                reporting_source: None,
                source_key: format!(
                    "transport-attempt:{}:{}",
                    evidence.transport_attempt_key,
                    if evidence.phase.starts_with("source_") {
                        "source"
                    } else {
                        "target"
                    }
                ),
                chamber_key: None,
                chamber_image_epoch: None,
                source_sequence: Some(peer_source_sequence(&evidence.phase)?),
                execution: serde_json::json!({
                    "trace_key": evidence.trace_key,
                    "distribution_execution_key": evidence.distribution_execution_key,
                    "transport_attempt_key": evidence.transport_attempt_key,
                    "source_graph_execution_key": evidence.source_graph_execution_key,
                    "source_effect_key": evidence.source_effect_key,
                    "source_signal_emission_key": evidence.source_signal_emission_key,
                    "source_inquiry_key": evidence.source_inquiry_key
                }),
                causes: vec![serde_json::json!({
                    "kind": "distribution_execution",
                    "key": evidence.distribution_execution_key
                })],
                authority: serde_json::json!({
                    "peer_cell_key": evidence.peer_cell_key,
                    "peer_cell_generation_key": evidence.peer_cell_generation_key,
                    "route_member_key": evidence.route_member_key,
                    "operation": evidence.operation
                }),
                outcome: evidence.outcome.clone(),
                commitments: serde_json::json!({
                    "observation_digest": observation_digest,
                    "peer_transport_evidence_digest": evidence.evidence_digest
                }),
            },
            CellHostObservation::Actor { evidence } => EvidenceRecordCandidate {
                evidence_key,
                event_type: format!("actor.{}", evidence.event_type),
                observation_basis: "cell_observed".to_owned(),
                observed_at_unix_ms,
                reporting_source: None,
                source_key: format!("actor:{}", evidence.evidence_digest),
                chamber_key: None,
                chamber_image_epoch: None,
                source_sequence: Some(1),
                execution: serde_json::json!({
                    "trace_key": evidence.trace_key,
                    "graph_execution_key": evidence.graph_execution_key,
                    "task_execution_key": evidence.task_execution_key
                }),
                causes: evidence
                    .task_execution_key
                    .as_ref()
                    .map_or_else(Vec::new, |key| {
                        vec![serde_json::json!({"kind": "task_execution", "key": key})]
                    }),
                authority: serde_json::json!({
                    "actor_object_key": evidence.actor_object_key,
                    "actor_state_key_digest": evidence.actor_state_key_digest,
                    "actor_assignment_epoch": evidence.actor_assignment_epoch,
                    "actor_mutation_key": evidence.actor_mutation_key,
                    "owner_chamber_key": evidence.owner_chamber_key,
                    "owner_image_digest": evidence.owner_image_digest,
                    "owner_image_epoch": evidence.owner_image_epoch,
                    "execution_path": evidence.execution_path,
                    "failure_class": evidence.failure_class
                }),
                outcome: evidence.outcome.clone(),
                commitments: serde_json::json!({
                    "expected_state_version": evidence.expected_state_version,
                    "committed_state_version": evidence.committed_state_version,
                    "state_digest": evidence.state_digest,
                    "result_digest": evidence.result_digest,
                    "endpoint_provenance_digest": evidence.endpoint_provenance_digest,
                    "affected_assignment_count": evidence.affected_assignment_count,
                    "actor_evidence_digest": evidence.evidence_digest
                }),
            },
            CellHostObservation::Launcher {
                chamber_key,
                receipt,
            } => EvidenceRecordCandidate {
                evidence_key,
                event_type: "chamber.launched".to_owned(),
                observation_basis: "cell_observed".to_owned(),
                observed_at_unix_ms,
                reporting_source: None,
                source_key: format!("cell:{}:cell_observed", receipt.bundle_id),
                chamber_key: None,
                chamber_image_epoch: None,
                source_sequence: Some(1),
                execution: serde_json::json!({}),
                causes: vec![],
                authority: serde_json::json!({
                    "chamber_key": chamber_key,
                    "launch_handle": receipt.launch_handle
                }),
                outcome: "launched".to_owned(),
                commitments: serde_json::json!({
                    "observation_digest": observation_digest,
                    "runsc_digest": receipt.observed_runsc_digest,
                    "rootfs_digest": receipt.observed_rootfs_digest
                }),
            },
            CellHostObservation::Chamber {
                chamber_key,
                evidence,
            } => EvidenceRecordCandidate {
                evidence_key,
                event_type: format!(
                    "chamber.{}",
                    serde_json::to_value(&evidence.kind)
                        .ok()
                        .and_then(|value| value.as_str().map(str::to_owned))
                        .ok_or_else(|| invalid("chamber evidence kind is invalid"))?
                ),
                observation_basis: "chamber_observed".to_owned(),
                observed_at_unix_ms,
                reporting_source: None,
                source_key: format!("chamber:{chamber_key}:chamber_observed"),
                chamber_key: Some(chamber_key.clone()),
                chamber_image_epoch: None,
                source_sequence: Some(evidence.sequence),
                execution: serde_json::json!({}),
                causes: vec![],
                authority: serde_json::json!({
                    "authority_revision": evidence.authority_revision,
                    "image_digest": evidence.image_digest
                }),
                outcome: evidence.outcome.clone(),
                commitments: serde_json::json!({
                    "observation_digest": observation_digest
                }),
            },
        };
        let terminal = match observation {
            CellHostObservation::Distribution { evidence } => {
                evidence.phase == "completed"
            }
            CellHostObservation::PeerTransport { evidence } => {
                matches!(
                    evidence.phase.as_str(),
                    "source_outcome" | "target_completed" | "target_replayed"
                )
            }
            CellHostObservation::Actor { .. } => true,
            CellHostObservation::Launcher { .. } => false,
            CellHostObservation::Chamber { evidence, .. } => {
                matches!(
                    evidence.kind,
                    EvidenceKind::VerificationRejected
                        | EvidenceKind::ArtifactRejected
                        | EvidenceKind::ImageRejected
                        | EvidenceKind::MaterializationRejected
                        | EvidenceKind::DelegationCompleted
                ) || (evidence.kind == EvidenceKind::LifecycleTransition
                    && matches!(
                        evidence.outcome.as_str(),
                        "draining" | "stopped" | "failed"
                    ))
            }
        };
        let mut journal = self
            .journal
            .lock()
            .map_err(|_| unavailable("host observation journal is unavailable"))?;
        if !processing_eligible {
            journal.append_processing_internal(candidate, terminal)?;
        } else if terminal {
            journal.append_terminal(candidate)?;
        } else {
            journal.append(candidate)?;
        }
        Ok(())
    }

    pub fn ensure_normal_capacity(&self) -> Result<(), CellError> {
        self.journal
            .lock()
            .map_err(|_| unavailable("host observation journal is unavailable"))?
            .ensure_normal_capacity()
    }

    fn journal(&self) -> Arc<Mutex<EvidenceJournal>> {
        Arc::clone(&self.journal)
    }
}

impl crate::DistributionExecutionEvidenceSink for JournalHostObservationSink {
    fn append_distribution_execution_evidence(
        &self,
        evidence: &DistributionExecutionEvidence,
    ) -> Result<(), CellError> {
        self.append(&CellHostObservation::Distribution {
            evidence: evidence.clone(),
        })
    }
}

impl crate::ActorLifecycleEvidenceSink for JournalHostObservationSink {
    fn append_actor_lifecycle_evidence(
        &self,
        evidence: &ActorLifecycleEvidence,
    ) -> Result<(), CellError> {
        evidence.validate()?;
        self.append(&CellHostObservation::Actor {
            evidence: evidence.clone(),
        })
    }
}

pub(crate) struct PreparedMemberActivation {
    client: ChamberClient<UnixStream>,
    host: OperationalSourceHost,
    _custody_binding: ExecutionCustodyBindingHandle,
    image: cadenza_chamber::RuntimeImageManifest,
    record: ChamberRecord,
    materializing_residency: ReplicaMemberResidency,
    observations: Arc<JournalHostObservationSink>,
    authority_assignment: CurrentActivationAssignment,
    activation_grant_key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConvergenceSourceAuthority {
    object_key: String,
    version_key: String,
    lane: String,
    trust_profile: String,
    artifact_key: String,
    artifact_digest: String,
    artifact_handler_key: String,
    artifact_provenance_ref: String,
    runtime_id: String,
    adapter_version: String,
    activation_policy_ref: String,
    execution_evidence_policy: cadenza_chamber::ExecutionEvidencePolicy,
    required_capabilities: Vec<crate::CapabilityGrant>,
    runtime_support_digest: String,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn prepare_convergence_member(
    member: &DesiredMember,
    grant: cadenza_chamber::OperationalActivationGrant,
    issuer_public_key: BootstrapKeyResolution,
    generation: &CellGenerationIdentity,
    cell: &DistributionCell,
    root_public_key: &BootstrapKeyResolution,
    runtime_components: &RuntimeComponentDigests,
    containment: &CellHostRuntimeContainment,
    provisioned_capability_mounts: &[CapabilityMount],
    database_parameters: &str,
    transport_identity: &CellTransportIdentity,
    control_signer: &Ed25519CellSigner,
    launcher: &mut LauncherClient,
    observations: Arc<JournalHostObservationSink>,
) -> Result<PreparedMemberActivation, CellError> {
    if grant.replica_key != member.replica_key
        || grant.assignment_epoch != member.assignment_epoch
        || grant.slice_key != member.slice_key
        || grant.chamber.environment_key != generation.environment_key
        || grant.chamber.cell_key != generation.cell_key
        || grant.chamber.cell_generation_key != generation.cell_generation_key
        || grant.chamber.image_epoch != member.assignment_epoch
        || !valid_chamber_containment_lifetime_ms(containment.maximum_lifetime_ms)
    {
        return Err(invalid(
            "convergence activation grant or containment identity drifted",
        ));
    }
    let source: ConvergenceSourceAuthority =
        serde_json::from_value(member.source.clone())
            .map_err(|_| invalid("convergence source authority is invalid"))?;
    if source.execution_evidence_policy != grant.runtime.execution_evidence_policy {
        return Err(invalid(
            "convergence source evidence policy differs from activation authority",
        ));
    }
    let runtime_support: cadenza_chamber::RuntimeSupportManifest =
        serde_json::from_value(member.materialization.runtime_support.clone())
            .map_err(|_| invalid("convergence runtime support is invalid"))?;
    let artifact_bytes = base64::engine::general_purpose::STANDARD
        .decode(&member.materialization.artifact_canonical_base64)
        .map_err(|_| invalid("convergence source artifact base64 is invalid"))?;
    let required = grant
        .required_capabilities
        .iter()
        .map(|capability| (&capability.capability_key, &capability.mode))
        .collect::<BTreeSet<_>>();
    let capability_mounts = provisioned_capability_mounts
        .iter()
        .filter(|mount| required.contains(&(&mount.capability_key, &mount.mode)))
        .cloned()
        .collect::<Vec<_>>();
    if capability_mounts.len() != required.len() {
        return Err(invalid(
            "convergence activation requires an unprovisioned capability",
        ));
    }
    let now = now_unix_ms()?;
    let expires_at_unix_ms = convergence_containment_expiry(
        now,
        grant.expires_at_unix_ms,
        containment.maximum_lifetime_ms,
    )?;
    let mut limits = containment.limits.clone();
    limits.maximum_frame_bytes = runtime_support
        .capability_facades
        .iter()
        .map(|facade| facade.maximum_result_bytes)
        .max()
        .unwrap_or(1_048_576)
        .max(1_048_576);
    let authority_assignment = CurrentActivationAssignment {
        cell_generation_key: grant.chamber.cell_generation_key.clone(),
        replica_key: grant.replica_key.clone(),
        assignment_epoch: grant.assignment_epoch,
        member_chamber_key: grant.member_chamber_key.clone(),
    };
    let activation = CellHostMemberActivation {
        replica_key: member.replica_key.clone(),
        envelope: ActivationEnvelope {
            chamber: grant.chamber.clone(),
            activation_nonce: grant.activation_nonce.clone(),
            authority_proof: ActivationAuthorityProof::OperationalActivationGrant(
                Box::new(grant.clone()),
            ),
            runtime_support,
        },
        artifact: ResolvedArtifact {
            reference: grant.artifact.clone(),
            bytes: artifact_bytes,
            provenance_ref: source.artifact_provenance_ref.clone(),
        },
        runtime_components: runtime_components.clone(),
        root_public_key: root_public_key.clone(),
        issuer_public_key: Some(issuer_public_key),
        capability_mounts,
        containment: CellHostMemberContainment {
            runsc_digest: containment.runsc_digest.clone(),
            runsc_platform: containment.runsc_platform.clone(),
            rootfs_digest: containment.rootfs_digest.clone(),
            limits,
            issued_at_unix_ms: now,
            expires_at_unix_ms,
        },
    };
    let source = RuntimeSliceProjection {
        environment_key: generation.environment_key.clone(),
        slice_key: member.slice_key.clone(),
        object_key: source.object_key,
        version_key: source.version_key,
        lane: source.lane,
        trust_profile: source.trust_profile,
        artifact_key: source.artifact_key,
        artifact_digest: source.artifact_digest,
        artifact_handler_key: source.artifact_handler_key,
        artifact_provenance_ref: source.artifact_provenance_ref,
        runtime_id: source.runtime_id,
        adapter_version: source.adapter_version,
        activation_policy_ref: source.activation_policy_ref,
        runtime_support_digest: source.runtime_support_digest,
        required_capabilities: source.required_capabilities,
        responsibilities: Vec::new(),
        artifact_revoked: false,
        status: "active".to_owned(),
    };
    let projection = crate::ReplicaDistributionProjection {
        environment_key: generation.environment_key.clone(),
        replica_key: member.replica_key.clone(),
        unit_key: member.unit_key.clone(),
        unit_definition_revision: member.unit_definition_revision,
        assignment_epoch: member.assignment_epoch,
        assignment_state: "assigned".to_owned(),
        cell: cell.clone(),
        members: Vec::new(),
    };
    let mut prepared = prepare_one(
        &activation,
        &projection,
        &source,
        generation,
        database_parameters,
        transport_identity,
        control_signer,
        launcher,
        observations,
    )?;
    prepared.authority_assignment = authority_assignment;
    prepared.activation_grant_key = grant.grant_key;
    Ok(prepared)
}

impl PreparedMemberActivation {
    pub(crate) fn materializing_residency(&self) -> &ReplicaMemberResidency {
        &self.materializing_residency
    }

    pub(crate) fn activate(
        mut self,
        activation_database_parameters: &str,
        authority_gateway_database_parameters: &str,
        reconciliation_database_parameters: &str,
        ledger_database_parameters: &str,
        transport_identity: &CellTransportIdentity,
    ) -> Result<
        (
            ChamberRecord,
            Box<dyn crate::ChamberControl>,
            ReplicaMemberResidency,
        ),
        CellError,
    > {
        let ready_digest = self.client.activate(&mut self.host)?;
        if ready_digest != self.image.image_digest {
            return Err(invalid("activated chamber image identity drifted"));
        }
        let chamber_key = self.record.chamber_key.clone();
        let control: Box<dyn crate::ChamberControl> = if self.image.source_slice_key
            == "slice.authority-access.v0"
            && self.image.artifact.handler_key == "authority-gateway-v0"
            && self.image.capabilities.iter().any(|mount| {
                mount.capability_key == "authority_access" && mount.mode == "admin"
            }) {
            let reader = PostgresActivationReader::connect_operational(
                activation_database_parameters,
                self.image.chamber.cell_key.clone(),
                self.authority_assignment.clone(),
                self.activation_grant_key.clone(),
            )?;
            let provider =
                PostgresAuthorityBroker::connect(authority_gateway_database_parameters)?;
            let session = CellAuthoritySession::establish(
                reader,
                provider,
                &self.image,
                &self.host.artifact,
                "slice.authority-access.v0",
            )
            .map_err(chamber_error)?;
            Box::new(ManagedChamberClient::new(self.client, self.host, session))
        } else if self.image.runtime_support.capability_facades.is_empty() {
            Box::new(ManagedChamberClient::new(
                self.client,
                self.host,
                DenyAuthority,
            ))
        } else if self.image.source_slice_key == "slice.meta.reconciliation-stem.v0" {
            let provider = ReconciliationControlProvider::new(
                PostgresReconciliationControl::connect(
                    reconciliation_database_parameters,
                )?,
                self.image.clone(),
            )
            .map_err(chamber_error)?;
            Box::new(ManagedChamberClient::with_capability_broker(
                self.client,
                self.host,
                DenyAuthority,
                provider,
            ))
        } else {
            let ledger = PostgresExecutionEvidenceLedger::new(ledger_database_parameters);
            let journal = self.observations.journal();
            let provider = ExecutionEvidenceCapabilityProvider::new(
                Arc::clone(&journal),
                ledger,
                self.image.clone(),
            );
            let managed = ManagedChamberClient::with_capability_broker(
                self.client,
                self.host,
                DenyAuthority,
                provider,
            );
            if self.image.source_slice_key
                == crate::evidence_processor::EXECUTION_EVIDENCE_PROCESSOR_SLICE_KEY
            {
                Box::new(crate::evidence_processor::EvidenceProcessorControl::start(
                    managed,
                    journal,
                    chamber_key,
                )?)
            } else {
                Box::new(managed)
            }
        };
        let now = now_unix_ms()?;
        let mut residency = self.materializing_residency;
        residency.status = "ready".to_owned();
        residency.observed_at_unix_ms = now;
        residency.expires_at_unix_ms = now
            .checked_add(60_000)
            .ok_or_else(|| invalid("ready residency expiry exceeds u64"))?;
        residency.residency_digest.clear();
        residency.attestation.signature.clear();
        residency = transport_identity.sign_replica_member_residency(residency)?;
        Ok((self.record, control, residency))
    }

    pub(crate) fn cancel(&mut self) -> Result<(), CellError> {
        self.client.stop_with_host(&mut self.host)
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn prepare_one(
    activation: &CellHostMemberActivation,
    projection: &crate::ReplicaDistributionProjection,
    source: &RuntimeSliceProjection,
    generation: &CellGenerationIdentity,
    database_parameters: &str,
    transport_identity: &CellTransportIdentity,
    control_signer: &Ed25519CellSigner,
    launcher: &mut LauncherClient,
    observations: Arc<JournalHostObservationSink>,
) -> Result<PreparedMemberActivation, CellError> {
    validate_activation(activation, projection, source, generation)?;
    let chamber = &activation.envelope.chamber;
    let artifacts = containment_artifacts(activation);
    let request = ContainmentPlanRequest {
        cell: CellIdentity {
            environment_key: generation.environment_key.clone(),
            cell_key: generation.cell_key.clone(),
            trust_profile: projection.cell.trust_profile.clone(),
            cell_public_key_ref: projection.cell.cell_public_key_ref.clone(),
        },
        chamber_key: chamber.chamber_key.clone(),
        image_epoch: chamber.image_epoch,
        authority_revision: chamber.authority_revision,
        activation_nonce: activation.envelope.activation_nonce.clone(),
        runsc_digest: activation.containment.runsc_digest.clone(),
        runsc_platform: activation.containment.runsc_platform.clone(),
        rootfs_digest: activation.containment.rootfs_digest.clone(),
        artifacts,
        limits: activation.containment.limits.clone(),
        issued_at_unix_ms: activation.containment.issued_at_unix_ms,
        expires_at_unix_ms: activation.containment.expires_at_unix_ms,
    };
    let plan = if uses_trusted_control_containment(&source.slice_key) {
        build_trusted_control_plan(request)?
    } else {
        build_source_isolated_plan(request)?
    };
    let containment = control_signer.attest(&plan)?;
    let authorization = control_signer
        .authorize_launcher(plan, activation.containment.expires_at_unix_ms)?;
    let (cell_io, chamber_io) = UnixStream::pair()
        .map_err(|_| unavailable("chamber protocol socket pair cannot be created"))?;
    let (custody_cell_io, custody_chamber_io) = UnixStream::pair()
        .map_err(|_| unavailable("execution custody socket pair cannot be created"))?;
    let maximum_frame_bytes = usize::try_from(
        activation.containment.limits.maximum_frame_bytes,
    )
    .map_err(|_| invalid("execution custody frame bound exceeds platform limits"))?;
    let custody_binding = spawn_execution_custody(
        custody_cell_io,
        maximum_frame_bytes,
        observations.journal(),
        chamber.environment_key.clone(),
        chamber.cell_key.clone(),
        chamber.cell_generation_key.clone(),
        chamber.chamber_key.clone(),
        chamber.image_epoch,
    );
    let receipt = launcher.launch(authorization, &chamber_io, &custody_chamber_io)?;
    drop(chamber_io);
    drop(custody_chamber_io);
    observations.append(&CellHostObservation::Launcher {
        chamber_key: chamber.chamber_key.clone(),
        receipt,
    })?;

    let activation_reader = match &activation.envelope.authority_proof {
        ActivationAuthorityProof::OperationalActivationGrant(grant) => {
            if activation.issuer_public_key.is_none() {
                return Err(invalid(
                    "operational activation requires the delegated issuer public key",
                ));
            }
            PostgresActivationReader::connect_operational(
                database_parameters,
                generation.cell_key.clone(),
                CurrentActivationAssignment {
                    cell_generation_key: grant.chamber.cell_generation_key.clone(),
                    replica_key: grant.replica_key.clone(),
                    assignment_epoch: grant.assignment_epoch,
                    member_chamber_key: grant.member_chamber_key.clone(),
                },
                grant.grant_key.clone(),
            )?
        }
        ActivationAuthorityProof::BootstrapHandoff(_) => {
            PostgresActivationReader::connect(
                database_parameters,
                generation.cell_key.clone(),
            )?
        }
    };
    let mut host = OperationalSourceHost {
        activation_reader,
        root_key: activation.root_public_key.clone(),
        issuer_key: activation.issuer_public_key.clone(),
        cell_key: control_signer.public_key_resolution(),
        artifact: activation.artifact.clone(),
        components: activation.runtime_components.clone(),
        containment,
        capability_mounts: activation.capability_mounts.clone(),
        chamber_key: chamber.chamber_key.clone(),
        processing_eligible: activation_processing_eligible(&activation.envelope),
        observations: Arc::clone(&observations),
    };
    let mut client = ChamberClient::new(
        cell_io,
        usize::try_from(activation.containment.limits.maximum_frame_bytes)
            .map_err(|_| invalid("chamber frame bound exceeds platform limits"))?,
    )?;
    client.hello()?;
    let image = client.prepare(activation.envelope.clone(), &mut host)?;
    custody_binding.bind(&image)?;
    let record = ChamberRecord {
        chamber_key: chamber.chamber_key.clone(),
        replica_key: activation.replica_key.clone(),
        source_slice_key: image.source_slice_key.clone(),
        lane: chamber.lane.clone(),
        image_revision: chamber.image_revision,
        image_epoch: chamber.image_epoch,
        image_digest: image.image_digest.clone(),
        state: ChamberServiceState::Starting,
        support_slice_keys: image.runtime_support.support_slice_keys.clone(),
        declared_signal_keys: image
            .runtime_support
            .signal_forwarders
            .iter()
            .map(|item| item.signal_key.clone())
            .collect(),
        observed_signal_keys: match &image.materialization {
            cadenza_chamber::MaterializationPlan::SourceSlice { slice } => slice
                .tasks
                .iter()
                .flat_map(|task| task.wiring.observed_signals.iter().cloned())
                .collect(),
            cadenza_chamber::MaterializationPlan::PrebuiltArtifact { .. } => Vec::new(),
        },
        declared_target_keys: image
            .runtime_support
            .target_proxies
            .iter()
            .map(|item| item.target_key.clone())
            .collect(),
    };
    let now = now_unix_ms()?;
    let materializing_residency =
        transport_identity.sign_replica_member_residency(ReplicaMemberResidency {
            contract: "cadenza.replica-member-residency".to_owned(),
            version: "0.1.0".to_owned(),
            environment_key: generation.environment_key.clone(),
            unit_key: projection.unit_key.clone(),
            replica_key: projection.replica_key.clone(),
            unit_definition_revision: projection.unit_definition_revision,
            assignment_epoch: projection.assignment_epoch,
            cell_key: generation.cell_key.clone(),
            cell_generation_key: generation.cell_generation_key.clone(),
            slice_key: source.slice_key.clone(),
            member_chamber_key: chamber.chamber_key.clone(),
            image_digest: image.image_digest.clone(),
            image_epoch: chamber.image_epoch,
            status: "materializing".to_owned(),
            observed_at_unix_ms: now,
            expires_at_unix_ms: now + 60_000,
            residency_digest: String::new(),
            attestation: ResidencyAttestation {
                transport_public_key_ref: transport_identity
                    .transport_public_key_ref
                    .clone(),
                algorithm: "ed25519".to_owned(),
                signature: String::new(),
            },
        })?;
    Ok(PreparedMemberActivation {
        client,
        host,
        _custody_binding: custody_binding,
        image,
        record,
        materializing_residency,
        observations,
        authority_assignment: CurrentActivationAssignment {
            cell_generation_key: chamber.cell_generation_key.clone(),
            replica_key: activation.replica_key.clone(),
            assignment_epoch: chamber.image_epoch,
            member_chamber_key: chamber.chamber_key.clone(),
        },
        activation_grant_key: String::new(),
    })
}

fn uses_trusted_control_containment(source_slice_key: &str) -> bool {
    source_slice_key == "slice.authority-access.v0"
}

fn convergence_containment_expiry(
    now_unix_ms: u64,
    grant_expires_at_unix_ms: u64,
    maximum_lifetime_ms: u64,
) -> Result<u64, CellError> {
    if grant_expires_at_unix_ms <= now_unix_ms {
        return Err(invalid("convergence activation grant already expired"));
    }
    now_unix_ms
        .checked_add(maximum_lifetime_ms)
        .ok_or_else(|| invalid("convergence containment expiry exceeds u64"))
}

#[derive(Debug, Clone)]
struct ExecutionCustodyBinding {
    environment_key: String,
    cell_key: String,
    cell_generation_key: String,
    chamber_key: String,
    chamber_image_epoch: u64,
    image_digest: Option<String>,
    runtime_language: Option<String>,
    adapter_key: Option<String>,
    evidence_profile: Option<String>,
    processing_eligible: Option<bool>,
}

#[derive(Clone)]
struct ExecutionCustodyBindingHandle {
    binding: Arc<Mutex<ExecutionCustodyBinding>>,
}

impl ExecutionCustodyBindingHandle {
    fn bind(
        &self,
        image: &cadenza_chamber::RuntimeImageManifest,
    ) -> Result<(), CellError> {
        let mut binding = self
            .binding
            .lock()
            .map_err(|_| unavailable("execution custody binding is unavailable"))?;
        if binding.image_digest.is_some()
            || image.chamber.environment_key != binding.environment_key
            || image.chamber.cell_key != binding.cell_key
            || image.chamber.cell_generation_key != binding.cell_generation_key
            || image.chamber.chamber_key != binding.chamber_key
            || image.chamber.image_epoch != binding.chamber_image_epoch
        {
            return Err(invalid("execution custody image binding drifted"));
        }
        binding.image_digest = Some(image.image_digest.clone());
        binding.runtime_language = Some(image.runtime.language_id.clone());
        binding.adapter_key = Some(format!(
            "{}@{}",
            image.runtime.runtime_id, image.runtime.adapter_version
        ));
        binding.evidence_profile =
            Some(image.runtime.execution_evidence_policy.profile.clone());
        binding.processing_eligible =
            Some(image.runtime.execution_evidence_policy.processing_eligible);
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_execution_custody(
    io: UnixStream,
    maximum_frame_bytes: usize,
    journal: Arc<Mutex<EvidenceJournal>>,
    environment_key: String,
    cell_key: String,
    cell_generation_key: String,
    chamber_key: String,
    chamber_image_epoch: u64,
) -> ExecutionCustodyBindingHandle {
    let handle = ExecutionCustodyBindingHandle {
        binding: Arc::new(Mutex::new(ExecutionCustodyBinding {
            environment_key,
            cell_key,
            cell_generation_key,
            chamber_key,
            chamber_image_epoch,
            image_digest: None,
            runtime_language: None,
            adapter_key: None,
            evidence_profile: None,
            processing_eligible: None,
        })),
    };
    let thread_binding = Arc::clone(&handle.binding);
    thread::spawn(move || {
        let Ok(mut transport) = CanonicalFrameTransport::new(io, maximum_frame_bytes)
        else {
            return;
        };
        loop {
            let Ok(command) = transport.receive::<ExecutionCustodyCommand>() else {
                return;
            };
            let ExecutionCustodyCommand::Capture {
                protocol,
                version,
                request_id,
                capture,
            } = command;
            let response = if protocol != EXECUTION_CUSTODY_PROTOCOL
                || version != EXECUTION_CUSTODY_VERSION
            {
                ExecutionCustodyMessage::Failure {
                    protocol: EXECUTION_CUSTODY_PROTOCOL.to_owned(),
                    version: EXECUTION_CUSTODY_VERSION.to_owned(),
                    request_id,
                    code: "protocol_invalid".to_owned(),
                    reason: "execution custody protocol binding is invalid".to_owned(),
                }
            } else if let Err(error) = capture.validate() {
                ExecutionCustodyMessage::Failure {
                    protocol: EXECUTION_CUSTODY_PROTOCOL.to_owned(),
                    version: EXECUTION_CUSTODY_VERSION.to_owned(),
                    request_id,
                    code: "capture_rejected".to_owned(),
                    reason: error.message,
                }
            } else {
                match capture_execution_evidence(&capture, &thread_binding, &journal) {
                    Ok(receipt) => ExecutionCustodyMessage::Receipt {
                        protocol: EXECUTION_CUSTODY_PROTOCOL.to_owned(),
                        version: EXECUTION_CUSTODY_VERSION.to_owned(),
                        request_id,
                        receipt,
                    },
                    Err(error) => ExecutionCustodyMessage::Failure {
                        protocol: EXECUTION_CUSTODY_PROTOCOL.to_owned(),
                        version: EXECUTION_CUSTODY_VERSION.to_owned(),
                        request_id,
                        code: "evidence_integrity_failed".to_owned(),
                        reason: error.message,
                    },
                }
            };
            if transport.send(&response).is_err() {
                return;
            }
        }
    });
    handle
}

fn capture_execution_evidence(
    capture: &cadenza_chamber::ExecutionEvidenceCapture,
    binding: &Arc<Mutex<ExecutionCustodyBinding>>,
    journal: &Arc<Mutex<EvidenceJournal>>,
) -> Result<cadenza_chamber::RuntimeCustodyReceipt, CellError> {
    let binding = binding
        .lock()
        .map_err(|_| unavailable("execution custody binding is unavailable"))?
        .clone();
    let image_digest = binding
        .image_digest
        .as_ref()
        .ok_or_else(|| invalid("execution custody image is not bound"))?;
    let runtime_language = binding
        .runtime_language
        .as_ref()
        .ok_or_else(|| invalid("execution custody runtime is not bound"))?;
    let adapter_key = binding
        .adapter_key
        .as_ref()
        .ok_or_else(|| invalid("execution custody adapter is not bound"))?;
    let evidence_profile = binding
        .evidence_profile
        .as_ref()
        .ok_or_else(|| invalid("execution custody evidence profile is not bound"))?;
    let processing_eligible = binding
        .processing_eligible
        .ok_or_else(|| invalid("execution custody processing policy is not bound"))?;
    if capture.capture_source.environment_key != binding.environment_key
        || capture.capture_source.cell_key != binding.cell_key
        || capture.capture_source.cell_generation_key != binding.cell_generation_key
        || capture.capture_source.chamber_key != binding.chamber_key
        || capture.capture_source.chamber_image_epoch != binding.chamber_image_epoch
        || capture.reporting_source.runtime_image_digest != *image_digest
        || capture.reporting_source.runtime_language != *runtime_language
        || capture.reporting_source.adapter_key != *adapter_key
        || capture.profile != *evidence_profile
        || capture.processing_eligible != processing_eligible
    {
        return Err(invalid("execution custody capture authority drifted"));
    }
    let reporting_source = serde_json::to_value(&capture.reporting_source)
        .map_err(|_| invalid("execution reporting source cannot be serialized"))?;
    let execution = serde_json::to_value(&capture.execution)
        .map_err(|_| invalid("execution identity cannot be serialized"))?;
    let causes = capture
        .causes
        .iter()
        .map(serde_json::to_value)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| invalid("execution causes cannot be serialized"))?;
    let authority = serde_json::to_value(&capture.authority)
        .map_err(|_| invalid("execution authority cannot be serialized"))?;
    let mut commitments = serde_json::to_value(&capture.commitments)
        .map_err(|_| invalid("execution commitments cannot be serialized"))?;
    commitments
        .as_object_mut()
        .ok_or_else(|| invalid("execution commitments are not an object"))?
        .insert(
            "runtime_report_digest".to_owned(),
            Value::String(capture.report_digest.clone()),
        );
    let candidate = EvidenceRecordCandidate {
        evidence_key: capture.evidence_key.clone(),
        event_type: capture.event_type.clone(),
        observation_basis: capture.observation_basis.clone(),
        observed_at_unix_ms: capture.observed_at_unix_ms,
        reporting_source: Some(reporting_source),
        source_key: format!("chamber:{}:runtime_reported", binding.chamber_key),
        chamber_key: Some(binding.chamber_key),
        chamber_image_epoch: Some(binding.chamber_image_epoch),
        source_sequence: Some(capture.report_sequence),
        execution,
        causes,
        authority,
        outcome: capture.outcome.clone(),
        commitments,
    };
    let mut journal = journal
        .lock()
        .map_err(|_| unavailable("execution custody journal is unavailable"))?;
    let terminal = is_terminal_runtime_event(&capture.event_type);
    if capture.processing_eligible && terminal {
        journal.append_terminal(candidate)
    } else if capture.processing_eligible {
        journal.append(candidate)
    } else {
        journal.append_processing_internal(candidate, terminal)
    }
}

fn is_terminal_runtime_event(event_type: &str) -> bool {
    matches!(
        event_type,
        "graph.concluded"
            | "task.completed"
            | "task.failed"
            | "relationship.resolved"
            | "signal.emitted"
            | "inquiry.completed"
            | "inquiry.failed"
            | "inquiry.responder_completed"
            | "inquiry.responder_failed"
            | "composition.completed"
            | "composition.failed"
    )
}

fn validate_activation(
    activation: &CellHostMemberActivation,
    projection: &crate::ReplicaDistributionProjection,
    source: &RuntimeSliceProjection,
    generation: &CellGenerationIdentity,
) -> Result<(), CellError> {
    let chamber = &activation.envelope.chamber;
    let support_digest = runtime_support_digest(&activation.envelope.runtime_support)
        .map_err(chamber_error)?;
    let expected_lane = match chamber.lane {
        ChamberLane::Business => "business",
        ChamberLane::MetaSupport => "meta_support",
        ChamberLane::TrustedControl => "trusted_control",
    };
    let grant = match &activation.envelope.authority_proof {
        ActivationAuthorityProof::OperationalActivationGrant(grant) => grant,
        ActivationAuthorityProof::BootstrapHandoff(_) => {
            return Err(invalid("member activation cannot use bootstrap handoff"))
        }
    };
    if activation.replica_key != projection.replica_key
        || source.slice_key != grant.slice_key
        || source.lane != expected_lane
        || source.status != "active"
        || source.artifact_revoked
        || source.artifact_key != activation.artifact.reference.artifact_key
        || source.artifact_digest != activation.artifact.reference.artifact_digest
        || source.artifact_handler_key != activation.artifact.reference.handler_key
        || source.artifact_provenance_ref != activation.artifact.provenance_ref
        || source.runtime_id != grant.runtime.runtime_id
        || source.adapter_version != grant.runtime.adapter_version
        || source.activation_policy_ref != grant.activation_policy_ref
        || source.runtime_support_digest != support_digest
        || chamber.environment_key != generation.environment_key
        || chamber.cell_key != generation.cell_key
        || chamber.cell_generation_key != generation.cell_generation_key
        || (chamber.lane == ChamberLane::TrustedControl
            && !matches!(
                source.slice_key.as_str(),
                "slice.meta.reconciliation-stem.v0" | "slice.authority-access.v0"
            ))
        || chamber.image_epoch == 0
    {
        return Err(invalid(
            "member activation differs from current slice or placement authority",
        ));
    }
    Ok(())
}

fn containment_artifacts(activation: &CellHostMemberActivation) -> Vec<ArtifactIdentity> {
    let components = &activation.runtime_components;
    [
        (
            activation.artifact.reference.artifact_key.clone(),
            activation.artifact.reference.artifact_digest.clone(),
        ),
        (
            "artifact.chamber.executable".to_owned(),
            components.chamber_artifact_digest.clone(),
        ),
        (
            "artifact.node.executable".to_owned(),
            components.node_artifact_digest.clone(),
        ),
        (
            "artifact.core.typescript".to_owned(),
            components.core_artifact_digest.clone(),
        ),
        (
            "artifact.adapter.typescript".to_owned(),
            components.adapter_artifact_digest.clone(),
        ),
        (
            "artifact.lock.typescript".to_owned(),
            components.dependency_lock_digest.clone(),
        ),
    ]
    .into_iter()
    .map(|(artifact_key, digest)| ArtifactIdentity {
        artifact_key,
        digest,
    })
    .collect()
}

struct OperationalSourceHost {
    activation_reader: PostgresActivationReader,
    root_key: BootstrapKeyResolution,
    issuer_key: Option<BootstrapKeyResolution>,
    cell_key: BootstrapKeyResolution,
    artifact: ResolvedArtifact,
    components: RuntimeComponentDigests,
    containment: ContainmentAttestation,
    capability_mounts: Vec<CapabilityMount>,
    chamber_key: String,
    processing_eligible: bool,
    observations: Arc<JournalHostObservationSink>,
}

impl TrustResolver for OperationalSourceHost {
    fn resolve_public_key(
        &self,
        reference: &str,
    ) -> Result<BootstrapKeyResolution, ChamberError> {
        if reference == self.root_key.public_key_ref {
            Ok(self.root_key.clone())
        } else if let Some(key) = self
            .issuer_key
            .as_ref()
            .filter(|key| reference == key.public_key_ref)
        {
            Ok(key.clone())
        } else if reference == self.cell_key.public_key_ref {
            Ok(self.cell_key.clone())
        } else {
            Err(ChamberError::new(
                ChamberFailureCode::TrustMismatch,
                "activation requested an unprovisioned trust key",
            ))
        }
    }
}

impl ActivationAuthorityReader for OperationalSourceHost {
    fn read_activation_authority(
        &self,
        environment_key: &str,
        slice_key: &str,
    ) -> Result<ActivationAuthority, ChamberError> {
        self.activation_reader
            .read_activation_authority(environment_key, slice_key)
    }
}

impl ContainmentProvider for OperationalSourceHost {
    fn containment_attestation(&self) -> Result<ContainmentAttestation, ChamberError> {
        Ok(self.containment.clone())
    }
}

impl CapabilityProvider for OperationalSourceHost {
    fn capability_mounts(&self) -> Result<Vec<CapabilityMount>, ChamberError> {
        Ok(self.capability_mounts.clone())
    }
}

impl RuntimeComponentProvider for OperationalSourceHost {
    fn runtime_component_digests(&self) -> Result<RuntimeComponentDigests, ChamberError> {
        Ok(self.components.clone())
    }
}

impl ArtifactResolver for OperationalSourceHost {
    fn resolve_artifact(
        &self,
        reference: &cadenza_chamber::ArtifactReference,
    ) -> Result<ResolvedArtifact, ChamberError> {
        if reference != &self.artifact.reference {
            return Err(ChamberError::new(
                ChamberFailureCode::ArtifactDigestMismatch,
                "activation requested an unprovisioned source artifact",
            ));
        }
        Ok(self.artifact.clone())
    }
}

impl EvidenceSink for OperationalSourceHost {
    fn append_evidence(&mut self, evidence: ChamberEvidence) -> Result<(), ChamberError> {
        self.observations
            .append_with_processing_eligibility(
                &CellHostObservation::Chamber {
                    chamber_key: self.chamber_key.clone(),
                    evidence,
                },
                self.processing_eligible,
            )
            .map_err(chamber_cell_error)
    }
}

fn activation_processing_eligible(envelope: &ActivationEnvelope) -> bool {
    match &envelope.authority_proof {
        ActivationAuthorityProof::OperationalActivationGrant(grant) => {
            grant.runtime.execution_evidence_policy.processing_eligible
        }
        ActivationAuthorityProof::BootstrapHandoff(_) => true,
    }
}

struct DenyAuthority;

impl AuthorityAccessBroker for DenyAuthority {
    fn invoke(
        &mut self,
        _: &cadenza_chamber::AuthorityAccessRequest,
    ) -> Result<Value, ChamberError> {
        Err(ChamberError::new(
            ChamberFailureCode::CapabilityDenied,
            "operational source chamber has no authority capability",
        ))
    }
}

fn distribution_source_sequence(phase: &str) -> Result<u64, CellError> {
    match phase {
        "requested" => Ok(1),
        "completed" => Ok(2),
        _ => Err(invalid("distribution evidence phase is invalid")),
    }
}

fn peer_source_sequence(phase: &str) -> Result<u64, CellError> {
    match phase {
        "source_attempted" | "target_accepted" => Ok(1),
        "source_outcome" | "target_started" | "target_replayed" => Ok(2),
        "target_completed" => Ok(3),
        _ => Err(invalid("peer transport evidence phase is invalid")),
    }
}

fn now_unix_ms() -> Result<u64, CellError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_millis()).ok())
        .ok_or_else(|| unavailable("system clock is outside supported range"))
}

fn chamber_error(error: ChamberError) -> CellError {
    CellError::new(
        CellFailureCode::HostAuthorityInvalid,
        format!("chamber activation authority is invalid: {}", error.message),
    )
}

fn chamber_cell_error(error: CellError) -> ChamberError {
    ChamberError::new(ChamberFailureCode::EvidenceRejected, error.message)
}

fn invalid(message: impl Into<String>) -> CellError {
    CellError::new(CellFailureCode::HostAuthorityInvalid, message)
}

fn unavailable(message: impl Into<String>) -> CellError {
    CellError::new(CellFailureCode::ProviderUnavailable, message)
}

#[cfg(test)]
mod tests {
    use cadenza_chamber::{
        ActivationIssuerDelegation, ActivationIssuerDelegationAttestation,
        ArtifactReference, ChamberIdentity, OperationalActivationGrant,
        OperationalActivationGrantAttestation, RuntimeRequirement,
        RuntimeSupportManifest,
    };

    use super::*;
    use crate::{
        CapabilityGrant, DistributionCell, ReplicaDistributionProjection,
        ReplicaMemberProjection, RuntimeResponsibility,
    };

    #[test]
    fn convergence_activation_agrees_with_projected_source_authority() {
        let generation = generation();
        let signer = Ed25519CellSigner::from_seed("key://cell/control", [3_u8; 32]);
        let projection = projection(&signer);
        let source = &projection.members[0].source;
        let mut activation = activation(
            &generation,
            "slice.business.source.v1",
            "chamber.business.source.1",
        );

        validate_activation(&activation, &projection, source, &generation).unwrap();
        activation.artifact.reference.artifact_digest = digest('f');
        assert!(
            validate_activation(&activation, &projection, source, &generation).is_err()
        );
    }

    #[test]
    fn convergence_activation_rejects_generation_and_lane_drift() {
        let generation = generation();
        let signer = Ed25519CellSigner::from_seed("key://cell/control", [3_u8; 32]);
        let projection = projection(&signer);
        let source = &projection.members[0].source;
        let mut activation = activation(
            &generation,
            "slice.business.source.v1",
            "chamber.business.source.1",
        );

        activation.envelope.chamber.cell_generation_key =
            "cell-generation.local.source.0002".to_owned();
        assert!(
            validate_activation(&activation, &projection, source, &generation).is_err()
        );
        activation.envelope.chamber.cell_generation_key =
            generation.cell_generation_key.clone();
        activation.envelope.chamber.lane = ChamberLane::TrustedControl;
        assert!(
            validate_activation(&activation, &projection, source, &generation).is_err()
        );
    }

    #[test]
    fn only_authority_support_uses_trusted_control_containment() {
        assert!(uses_trusted_control_containment(
            "slice.authority-access.v0"
        ));
        assert!(!uses_trusted_control_containment(
            "slice.meta.reconciliation-stem.v0"
        ));
        assert!(!uses_trusted_control_containment(
            "slice.business.source.v1"
        ));
    }

    #[test]
    fn live_activation_grant_authorizes_an_independent_containment_lifetime() {
        let now = 1_000_000;
        assert_eq!(
            convergence_containment_expiry(
                now,
                now + 300_000,
                MAXIMUM_CHAMBER_CONTAINMENT_LIFETIME_MS,
            )
            .unwrap(),
            now + MAXIMUM_CHAMBER_CONTAINMENT_LIFETIME_MS
        );
        assert!(convergence_containment_expiry(now, now, 1).is_err());
        assert!(convergence_containment_expiry(u64::MAX - 1, u64::MAX, 2).is_err());
    }

    fn generation() -> CellGenerationIdentity {
        CellGenerationIdentity {
            environment_key: "environment.local.primary".to_owned(),
            cell_key: "cell.local.source.1".to_owned(),
            cell_generation_key: "cell-generation.local.source.0001".to_owned(),
        }
    }

    fn projection(signer: &Ed25519CellSigner) -> ReplicaDistributionProjection {
        let cell = DistributionCell {
            environment_key: "environment.local.primary".to_owned(),
            cell_key: "cell.local.source.1".to_owned(),
            trust_profile: "standard".to_owned(),
            cell_public_key_ref: signer.public_key_ref().to_owned(),
            transport_public_key_ref: "key://cell/transport".to_owned(),
            transport_key_digest: digest('1'),
            evidence_public_key_ref: "key://cell/evidence".to_owned(),
            evidence_key_digest: digest('2'),
            internal_endpoint: "127.0.0.1:43201".to_owned(),
            transport_protocol: "cadenza-cell-tls-v0".to_owned(),
            capability_grants: vec![CapabilityGrant {
                capability_key: "network_client".to_owned(),
                mode: "use".to_owned(),
            }],
            slot_capacity: 2,
            status: "active".to_owned(),
            enrolled_at: "2026-07-14T00:00:00Z".to_owned(),
        };
        ReplicaDistributionProjection {
            environment_key: cell.environment_key.clone(),
            replica_key: "replica.source.1".to_owned(),
            unit_key: "unit.source".to_owned(),
            unit_definition_revision: 1,
            assignment_epoch: 1,
            assignment_state: "assigned".to_owned(),
            cell,
            members: vec![ReplicaMemberProjection {
                slice_key: "slice.business.source.v1".to_owned(),
                role: "primary".to_owned(),
                source: source("slice.business.source.v1"),
                residency: None,
            }],
        }
    }

    fn source(slice_key: &str) -> RuntimeSliceProjection {
        RuntimeSliceProjection {
            environment_key: "environment.local.primary".to_owned(),
            slice_key: slice_key.to_owned(),
            object_key: format!("object.{slice_key}"),
            version_key: format!("version.{slice_key}.0001"),
            lane: if slice_key.contains("meta") {
                "meta_support".to_owned()
            } else {
                "business".to_owned()
            },
            trust_profile: "standard".to_owned(),
            artifact_key: format!("artifact.{slice_key}"),
            artifact_digest: digest('2'),
            artifact_handler_key: "cadenza-source-slice-v0".to_owned(),
            artifact_provenance_ref: format!("authority-store://{slice_key}"),
            runtime_id: "cadenza.runtime.typescript".to_owned(),
            adapter_version: "0.1.0".to_owned(),
            activation_policy_ref: "policy.activation.source.v1".to_owned(),
            runtime_support_digest: runtime_support_digest(&runtime_support()).unwrap(),
            required_capabilities: vec![],
            responsibilities: vec![RuntimeResponsibility {
                kind: "task".to_owned(),
                key: "task.test".to_owned(),
            }],
            artifact_revoked: false,
            status: "active".to_owned(),
        }
    }

    fn activation(
        generation: &CellGenerationIdentity,
        slice_key: &str,
        chamber_key: &str,
    ) -> CellHostMemberActivation {
        let runtime_support = runtime_support();
        let support_digest = runtime_support_digest(&runtime_support).unwrap();
        let artifact = ArtifactReference {
            artifact_key: format!("artifact.{slice_key}"),
            artifact_digest: digest('2'),
            handler_key: "cadenza-source-slice-v0".to_owned(),
        };
        let chamber = ChamberIdentity {
            chamber_key: chamber_key.to_owned(),
            cell_key: generation.cell_key.clone(),
            cell_generation_key: generation.cell_generation_key.clone(),
            environment_key: generation.environment_key.clone(),
            lane: if slice_key.contains("meta") {
                ChamberLane::MetaSupport
            } else {
                ChamberLane::Business
            },
            image_revision: 1,
            image_epoch: 1,
            authority_revision: 1,
            projection_revision: 1,
        };
        CellHostMemberActivation {
            replica_key: "replica.source.1".to_owned(),
            envelope: ActivationEnvelope {
                chamber: chamber.clone(),
                activation_nonce: format!("activation.{chamber_key}"),
                authority_proof: ActivationAuthorityProof::OperationalActivationGrant(
                    Box::new(OperationalActivationGrant {
                        contract: "cadenza.operational-activation-grant".to_owned(),
                        version: "0.2.0".to_owned(),
                        grant_key: format!("grant.{chamber_key}"),
                        chamber,
                        activation_nonce: format!("activation.{chamber_key}"),
                        authority_revision: 1,
                        trust_root_key_id: "root.test.1".to_owned(),
                        trust_root_version: 1,
                        trust_root_public_key_ref: "key://root/test".to_owned(),
                        issuer_delegation: ActivationIssuerDelegation {
                            contract: "cadenza.activation-issuer-delegation".to_owned(),
                            version: "0.1.0".to_owned(),
                            delegation_key: "delegation.activation-issuer.test.1"
                                .to_owned(),
                            environment_key: generation.environment_key.clone(),
                            delegation_revision: 1,
                            issuer_key_id: "key.activation-issuer.test.1".to_owned(),
                            issuer_public_key_ref: "key://activation-issuer/test"
                                .to_owned(),
                            issuer_public_key_digest: digest('d'),
                            key_purpose: "operational_activation".to_owned(),
                            permission: "issue_operational_activation".to_owned(),
                            supported_runtime_ids: vec![
                                "cadenza.runtime.typescript".to_owned()
                            ],
                            supported_artifact_handler_keys: vec![
                                "cadenza-source-slice-v0".to_owned(),
                            ],
                            maximum_grant_lifetime_ms: 300_000,
                            revocation_key: "revocation.activation-issuer.test.1"
                                .to_owned(),
                            issued_at_unix_ms: 1,
                            expires_at_unix_ms: 2,
                            trust_root_key_id: "root.test.1".to_owned(),
                            trust_root_version: 1,
                            trust_root_public_key_ref: "key://root/test".to_owned(),
                            delegation_digest: digest('e'),
                            attestation: ActivationIssuerDelegationAttestation {
                                signing_key_id: "root.test.1".to_owned(),
                                algorithm: "ed25519".to_owned(),
                                signature: "base64:test".to_owned(),
                            },
                        },
                        cell_public_key_ref: "key://cell/control".to_owned(),
                        cell_trust_profile: "standard".to_owned(),
                        replica_key: "replica.source.1".to_owned(),
                        assignment_epoch: 1,
                        member_chamber_key: chamber_key.to_owned(),
                        slice_key: slice_key.to_owned(),
                        slice_object_key: format!("object.{slice_key}"),
                        slice_version_key: format!("version.{slice_key}.0001"),
                        slice_trust_profile: "standard".to_owned(),
                        artifact: artifact.clone(),
                        runtime: RuntimeRequirement {
                            runtime_id: "cadenza.runtime.typescript".to_owned(),
                            language_id: "typescript".to_owned(),
                            adapter_version: "0.1.0".to_owned(),
                            isolation: "chamber_process".to_owned(),
                            execution_evidence_policy: Default::default(),
                        },
                        activation_policy_ref: "policy.activation.source.v1".to_owned(),
                        required_capabilities: vec![],
                        runtime_support_digest: support_digest,
                        issued_at_unix_ms: 1,
                        expires_at_unix_ms: 2,
                        grant_digest: digest('4'),
                        attestation: OperationalActivationGrantAttestation {
                            signing_key_id: "key.activation-issuer.test.1".to_owned(),
                            algorithm: "ed25519".to_owned(),
                            signature: "base64:test".to_owned(),
                        },
                    }),
                ),
                runtime_support,
            },
            artifact: ResolvedArtifact {
                reference: artifact,
                bytes: b"{}".to_vec(),
                provenance_ref: format!("authority-store://{slice_key}"),
            },
            runtime_components: RuntimeComponentDigests {
                chamber_artifact_digest: digest('6'),
                node_artifact_digest: digest('7'),
                core_artifact_digest: digest('8'),
                adapter_artifact_digest: digest('9'),
                dependency_lock_digest: digest('a'),
            },
            root_public_key: BootstrapKeyResolution {
                public_key_ref: "key://root/test".to_owned(),
                algorithm: "ed25519".to_owned(),
                public_key_spki_base64: "test".to_owned(),
            },
            issuer_public_key: Some(BootstrapKeyResolution {
                public_key_ref: "key://activation-issuer/test".to_owned(),
                algorithm: "ed25519".to_owned(),
                public_key_spki_base64: "test".to_owned(),
            }),
            capability_mounts: vec![],
            containment: CellHostMemberContainment {
                runsc_digest: digest('b'),
                runsc_platform: "systrap".to_owned(),
                rootfs_digest: digest('c'),
                limits: ContainmentLimits {
                    memory_limit_bytes: 64 * 1024 * 1024,
                    cpu_quota_micros: 100_000,
                    pids_limit: 32,
                    maximum_stderr_bytes: 65_536,
                    maximum_frame_bytes: 1_048_576,
                },
                issued_at_unix_ms: 1,
                expires_at_unix_ms: 2,
            },
        }
    }

    fn runtime_support() -> RuntimeSupportManifest {
        RuntimeSupportManifest {
            implementation_digest: digest('5'),
            support_slice_keys: vec![],
            signal_forwarders: vec![],
            target_proxies: vec![],
            capability_facades: vec![],
        }
    }

    fn digest(value: char) -> String {
        format!("sha256:{}", value.to_string().repeat(64))
    }
}
