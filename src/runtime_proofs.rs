use cadenza_chamber::{
    canonical_sha256, ChamberError, ChamberEvidence, ChamberFailureCode,
    ContainmentAttestation, EvidenceKind, RuntimeImageManifest,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{
    RuntimeAuthorityEvidence, RuntimeAuthorityEvidenceReceipt,
    RuntimeAuthorityEvidenceType,
};

pub trait ChamberEvidenceSource {
    fn chamber_evidence(&self) -> &[ChamberEvidence];
}

pub trait RuntimeEvidencePublisher {
    fn append_runtime_evidence(
        &self,
        evidence: &RuntimeAuthorityEvidence,
    ) -> Result<RuntimeAuthorityEvidenceReceipt, ChamberError>;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeEvidenceReference {
    pub evidence_key: String,
    pub evidence_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeActivationProofs {
    pub containment: RuntimeAuthorityEvidence,
    pub materialization: RuntimeAuthorityEvidence,
    pub readiness: RuntimeAuthorityEvidence,
}

impl RuntimeActivationProofs {
    pub fn from_evidence(
        image: &RuntimeImageManifest,
        attestation: &ContainmentAttestation,
        evidence: &[ChamberEvidence],
        recorded_by: &str,
    ) -> Result<Self, ChamberError> {
        validate_evidence_chain(image, evidence)?;
        let measurement = attestation.measurement.as_ref().ok_or_else(|| {
            rejected("runtime containment proof omitted its signed measurement")
        })?;
        if measurement.environment_key != image.chamber.environment_key
            || measurement.cell_key != image.chamber.cell_key
            || measurement.chamber_key != image.chamber.chamber_key
            || measurement.image_epoch != image.chamber.image_epoch
            || measurement.authority_revision != image.source_authority_revision
            || measurement.profile != "trusted_control_v0"
        {
            return Err(rejected(
                "runtime containment proof differs from the activated image",
            ));
        }
        let materialized = unique_event(
            evidence,
            EvidenceKind::MaterializationSucceeded,
            Some("accepted"),
        )?;
        let ready = evidence
            .iter()
            .filter(|item| {
                item.kind == EvidenceKind::LifecycleTransition && item.outcome == "ready"
            })
            .collect::<Vec<_>>();
        if ready.len() != 1 {
            return Err(rejected(
                "runtime evidence must contain exactly one readiness transition",
            ));
        }
        let identified =
            unique_event(evidence, EvidenceKind::AdapterIdentified, Some("accepted"))?;
        let base = |evidence_type, facts| {
            build_evidence(image, evidence_type, recorded_by, facts)
        };
        Ok(Self {
            containment: base(
                RuntimeAuthorityEvidenceType::Containment,
                json!({
                    "attestation_ref": attestation.attestation_ref,
                    "host_key": attestation.host_key,
                    "profile": measurement.profile,
                    "profile_digest": measurement.profile_digest,
                    "plan_digest": measurement.plan_digest,
                    "runsc_digest": measurement.runsc_digest,
                    "runsc_platform": measurement.runsc_platform,
                    "rootfs_digest": measurement.rootfs_digest,
                    "artifact_digests": measurement.artifact_digests,
                    "measurement_digest": canonical_sha256(
                        &serde_json::to_value(measurement).map_err(|error| {
                            ChamberError::new(
                                ChamberFailureCode::AdapterProtocolInvalid,
                                format!("containment measurement cannot be serialized: {error}"),
                            )
                        })?,
                    )?,
                }),
            )?,
            materialization: base(
                RuntimeAuthorityEvidenceType::Materialization,
                json!({
                    "adapter_identified_evidence_key": identified.evidence_key,
                    "adapter_identified_sequence": identified.sequence,
                    "materialization_evidence_key": materialized.evidence_key,
                    "materialization_sequence": materialized.sequence,
                    "runtime_components": image.runtime_components,
                }),
            )?,
            readiness: base(
                RuntimeAuthorityEvidenceType::Readiness,
                json!({
                    "readiness_evidence_key": ready[0].evidence_key,
                    "readiness_sequence": ready[0].sequence,
                    "lifecycle_state": "ready",
                    "evidence_chain_length": evidence.len(),
                }),
            )?,
        })
    }

    pub fn publish<P: RuntimeEvidencePublisher>(
        &self,
        publisher: &P,
    ) -> Result<RuntimeActivationProofReferences, ChamberError> {
        let containment = publisher.append_runtime_evidence(&self.containment)?;
        let materialization = publisher.append_runtime_evidence(&self.materialization)?;
        let readiness = publisher.append_runtime_evidence(&self.readiness)?;
        Ok(RuntimeActivationProofReferences {
            containment: reference(&containment),
            materialization: reference(&materialization),
            readiness: reference(&readiness),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeActivationProofReferences {
    pub containment: RuntimeEvidenceReference,
    pub materialization: RuntimeEvidenceReference,
    pub readiness: RuntimeEvidenceReference,
}

impl RuntimeActivationProofReferences {
    pub fn operational_transition_payload(
        &self,
        image: &RuntimeImageManifest,
        handoff_key: &str,
        expected_trust_root_version: u64,
        bootstrap_owner_retirement: &RuntimeEvidenceReference,
    ) -> Result<Value, ChamberError> {
        if handoff_key.is_empty() || expected_trust_root_version == 0 {
            return Err(rejected(
                "operational transition handoff or trust-root identity is invalid",
            ));
        }
        Ok(json!({
            "handoff_key": handoff_key,
            "expected_trust_root_version": expected_trust_root_version,
            "gateway_artifact_key": image.artifact.artifact_key,
            "gateway_artifact_digest": image.artifact.artifact_digest,
            "containment_evidence": self.containment,
            "materialization_evidence": self.materialization,
            "readiness_evidence": self.readiness,
            "bootstrap_owner_retirement_evidence": bootstrap_owner_retirement,
        }))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BootstrapOwnerRetirementMethod {
    LoginDisabled,
    CredentialRotated,
}

impl BootstrapOwnerRetirementMethod {
    fn as_str(self) -> &'static str {
        match self {
            Self::LoginDisabled => "login_disabled",
            Self::CredentialRotated => "credential_rotated",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapOwnerRetirementProof {
    pub deployment_proof_ref: String,
    pub bootstrap_principal_key: String,
    pub method: BootstrapOwnerRetirementMethod,
    pub active_sessions_remaining: u64,
    pub authentication_attempted: bool,
    pub authentication_rejected: bool,
    pub normalized_rejection: String,
    pub verified_at_unix_ms: u64,
}

impl BootstrapOwnerRetirementProof {
    pub fn into_runtime_evidence(
        &self,
        image: &RuntimeImageManifest,
        recorded_by: &str,
    ) -> Result<RuntimeAuthorityEvidence, ChamberError> {
        if !self.deployment_proof_ref.starts_with("proofref://")
            || self.bootstrap_principal_key.is_empty()
            || self
                .bootstrap_principal_key
                .chars()
                .any(char::is_whitespace)
            || self.active_sessions_remaining != 0
            || !self.authentication_attempted
            || !self.authentication_rejected
            || self.normalized_rejection != "bootstrap_principal_authentication_rejected"
            || self.verified_at_unix_ms == 0
        {
            return Err(rejected(
                "bootstrap-owner retirement proof is incomplete or unverified",
            ));
        }
        build_evidence(
            image,
            RuntimeAuthorityEvidenceType::BootstrapOwnerRetirement,
            recorded_by,
            json!({
                "deployment_proof_ref": self.deployment_proof_ref,
                "bootstrap_principal_key": self.bootstrap_principal_key,
                "retirement_method": self.method.as_str(),
                "active_sessions_remaining": self.active_sessions_remaining,
                "authentication_attempted": self.authentication_attempted,
                "authentication_rejected": self.authentication_rejected,
                "normalized_rejection": self.normalized_rejection,
                "verified_at_unix_ms": self.verified_at_unix_ms,
            }),
        )
    }
}

fn build_evidence(
    image: &RuntimeImageManifest,
    evidence_type: RuntimeAuthorityEvidenceType,
    recorded_by: &str,
    facts: Value,
) -> Result<RuntimeAuthorityEvidence, ChamberError> {
    let type_name = evidence_type.as_str();
    let evidence_key = format!(
        "evidence.runtime.{}.epoch-{}.{}",
        image.chamber.chamber_key, image.chamber.image_epoch, type_name
    );
    let digest_source = json!({
        "evidence_key": evidence_key,
        "environment_key": image.chamber.environment_key,
        "evidence_type": type_name,
        "cell_key": image.chamber.cell_key,
        "chamber_key": image.chamber.chamber_key,
        "image_digest": image.image_digest,
        "image_epoch": image.chamber.image_epoch,
        "artifact_key": image.artifact.artifact_key,
        "artifact_digest": image.artifact.artifact_digest,
        "expected_authority_revision": image.source_authority_revision,
        "recorded_by": recorded_by,
        "facts": facts,
    });
    let evidence_digest = canonical_sha256(&digest_source)?;
    Ok(RuntimeAuthorityEvidence {
        evidence_key,
        environment_key: image.chamber.environment_key.clone(),
        evidence_type,
        cell_key: image.chamber.cell_key.clone(),
        chamber_key: image.chamber.chamber_key.clone(),
        image_digest: image.image_digest.clone(),
        image_epoch: image.chamber.image_epoch,
        artifact_key: image.artifact.artifact_key.clone(),
        artifact_digest: image.artifact.artifact_digest.clone(),
        expected_authority_revision: image.source_authority_revision,
        recorded_by: recorded_by.to_owned(),
        facts,
        evidence_digest,
    })
}

fn validate_evidence_chain(
    image: &RuntimeImageManifest,
    evidence: &[ChamberEvidence],
) -> Result<(), ChamberError> {
    if evidence.is_empty() {
        return Err(rejected("runtime activation evidence is empty"));
    }
    for (index, item) in evidence.iter().enumerate() {
        let expected_sequence = u64::try_from(index)
            .ok()
            .and_then(|value| value.checked_add(1))
            .ok_or_else(|| rejected("runtime evidence sequence exceeds u64"))?;
        if item.sequence != expected_sequence
            || item.environment_key != image.chamber.environment_key
            || item.chamber_key != image.chamber.chamber_key
            || item.authority_revision != image.source_authority_revision
            || item
                .image_digest
                .as_ref()
                .is_some_and(|digest| digest != &image.image_digest)
        {
            return Err(rejected(
                "runtime evidence sequence or image authority binding is invalid",
            ));
        }
    }
    Ok(())
}

fn unique_event<'a>(
    evidence: &'a [ChamberEvidence],
    kind: EvidenceKind,
    outcome: Option<&str>,
) -> Result<&'a ChamberEvidence, ChamberError> {
    let matches = evidence
        .iter()
        .filter(|item| {
            item.kind == kind && outcome.is_none_or(|value| item.outcome == value)
        })
        .collect::<Vec<_>>();
    if matches.len() != 1 {
        return Err(rejected(
            "runtime evidence omitted or duplicated a required activation event",
        ));
    }
    Ok(matches[0])
}

fn reference(receipt: &RuntimeAuthorityEvidenceReceipt) -> RuntimeEvidenceReference {
    RuntimeEvidenceReference {
        evidence_key: receipt.evidence_key.clone(),
        evidence_digest: receipt.evidence_digest.clone(),
    }
}

fn rejected(message: impl Into<String>) -> ChamberError {
    ChamberError::new(ChamberFailureCode::EvidenceRejected, message)
}
