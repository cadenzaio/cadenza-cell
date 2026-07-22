use base64::Engine;
use cadenza_chamber::{canonical_sha256, BootstrapKeyResolution, ChamberLane};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::{CellError, CellFailureCode};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentAttestation {
    pub signing_key_id: String,
    pub algorithm: String,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CellEnrollmentGrant {
    pub contract: String,
    pub version: String,
    pub grant_key: String,
    pub enrollment_nonce: String,
    pub environment_key: String,
    pub authority_revision: u64,
    pub trust_root_key_id: String,
    pub trust_root_version: u64,
    pub trust_root_public_key_ref: String,
    pub cell_key: String,
    pub trust_profile: String,
    pub cell_public_key_ref: String,
    pub transport_public_key_ref: String,
    pub transport_key_digest: String,
    pub evidence_public_key_ref: String,
    pub evidence_key_digest: String,
    pub internal_endpoint: String,
    pub transport_protocol: String,
    pub capability_grants: Vec<CapabilityGrant>,
    pub slot_capacity: u64,
    pub issued_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
    pub grant_digest: String,
    pub attestation: EnrollmentAttestation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidatePossessionProof {
    pub transport_public_key_ref: String,
    pub evidence_public_key_ref: String,
    pub algorithm: String,
    pub transport_signature: String,
    pub evidence_signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentAuthority {
    pub cell_key: String,
    pub trust_profile: String,
    pub cell_public_key_ref: String,
    pub transport_public_key_ref: String,
    pub transport_key_digest: String,
    pub evidence_public_key_ref: String,
    pub evidence_key_digest: String,
    pub internal_endpoint: String,
    pub transport_protocol: String,
    pub capability_grants: Vec<CapabilityGrant>,
    pub slot_capacity: u64,
    pub grant_key: String,
    pub grant_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedCellEnrollmentProof {
    pub proof_key: String,
    pub environment_key: String,
    pub grant_key: String,
    pub enrollment_nonce: String,
    pub grant_digest: String,
    pub root_key_id: String,
    pub trust_root_version: u64,
    pub transport_public_key_ref: String,
    pub evidence_public_key_ref: String,
    pub root_signature_verified: bool,
    pub possession_verified: bool,
    pub evidence_possession_verified: bool,
    pub verified_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
    pub authority_revision: u64,
    pub proof_digest: String,
    pub enrollment_authority: EnrollmentAuthority,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResidencyAttestation {
    pub transport_public_key_ref: String,
    pub algorithm: String,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicaMemberResidency {
    pub contract: String,
    pub version: String,
    pub environment_key: String,
    pub unit_key: String,
    pub replica_key: String,
    pub unit_definition_revision: u64,
    pub assignment_epoch: u64,
    pub cell_key: String,
    pub cell_generation_key: String,
    pub slice_key: String,
    pub member_chamber_key: String,
    pub image_digest: String,
    pub image_epoch: u64,
    pub status: String,
    pub observed_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
    pub residency_digest: String,
    pub attestation: ResidencyAttestation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedReplicaMemberResidency {
    pub replica_key: String,
    pub unit_key: String,
    pub unit_definition_revision: u64,
    pub assignment_epoch: u64,
    pub cell_key: String,
    pub cell_generation_key: String,
    pub slice_key: String,
    pub member_chamber_key: String,
    pub image_digest: String,
    pub image_epoch: u64,
    pub status: String,
    pub observed_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
    pub residency_digest: String,
    pub transport_public_key_ref: String,
    pub signature: String,
    pub signature_verified: bool,
}

pub fn verify_cell_enrollment(
    grant: &CellEnrollmentGrant,
    possession: &CandidatePossessionProof,
    root_key: &BootstrapKeyResolution,
    transport_key: &BootstrapKeyResolution,
    evidence_key: &BootstrapKeyResolution,
    now_unix_ms: u64,
) -> Result<VerifiedCellEnrollmentProof, CellError> {
    if grant.contract != "cadenza.cell-enrollment-grant"
        || grant.version != "0.1.0"
        || grant.authority_revision == 0
        || grant.trust_root_version == 0
        || grant.slot_capacity == 0
        || now_unix_ms == 0
        || grant.issued_at_unix_ms > now_unix_ms
        || grant.expires_at_unix_ms < now_unix_ms
        || grant.expires_at_unix_ms <= grant.issued_at_unix_ms
        || grant.expires_at_unix_ms - grant.issued_at_unix_ms > 300_000
        || grant.cell_public_key_ref == grant.transport_public_key_ref
        || grant.cell_public_key_ref == grant.evidence_public_key_ref
        || grant.transport_public_key_ref == grant.evidence_public_key_ref
        || grant.transport_protocol != "cadenza-cell-tls-v0"
        || !matches!(grant.trust_profile.as_str(), "trusted_control" | "standard")
        || !valid_internal_endpoint(&grant.internal_endpoint)
    {
        return Err(enrollment_invalid("cell enrollment grant shape is invalid"));
    }
    if grant.trust_profile == "standard"
        && grant.capability_grants.iter().any(|capability| {
            capability.mode == "admin"
                || matches!(
                    capability.capability_key.as_str(),
                    "authority_access" | "cell_control"
                )
        })
    {
        return Err(enrollment_invalid(
            "standard cell enrollment contains privileged capability",
        ));
    }
    if grant.capability_grants.windows(2).any(|pair| {
        (&pair[0].capability_key, &pair[0].mode)
            >= (&pair[1].capability_key, &pair[1].mode)
    }) {
        return Err(enrollment_invalid(
            "cell enrollment capabilities are not sorted and unique",
        ));
    }
    if grant.trust_root_public_key_ref != root_key.public_key_ref
        || grant.transport_public_key_ref != transport_key.public_key_ref
        || grant.evidence_public_key_ref != evidence_key.public_key_ref
        || grant.attestation.signing_key_id != grant.trust_root_key_id
        || grant.attestation.algorithm != "ed25519"
        || possession.transport_public_key_ref != grant.transport_public_key_ref
        || possession.evidence_public_key_ref != grant.evidence_public_key_ref
        || possession.algorithm != "ed25519"
    {
        return Err(signature_failed("cell enrollment key identity drifted"));
    }

    let mut body = serde_json::to_value(grant)
        .map_err(|_| enrollment_invalid("cell enrollment grant cannot be serialized"))?;
    let object = body
        .as_object_mut()
        .ok_or_else(|| enrollment_invalid("cell enrollment grant is not an object"))?;
    object.remove("grant_digest");
    object.remove("attestation");
    let digest = canonical_sha256(&body)
        .map_err(|_| enrollment_invalid("cell enrollment grant is not canonical"))?;
    if grant.grant_digest != digest {
        return Err(signature_failed("cell enrollment grant digest mismatch"));
    }
    let transport_der = public_key_der(transport_key)?;
    let transport_digest =
        format!("sha256:{}", hex::encode(Sha256::digest(&transport_der)));
    if transport_digest != grant.transport_key_digest {
        return Err(signature_failed("cell transport-key digest mismatch"));
    }
    let evidence_der = public_key_der(evidence_key)?;
    let evidence_digest =
        format!("sha256:{}", hex::encode(Sha256::digest(&evidence_der)));
    if evidence_digest != grant.evidence_key_digest {
        return Err(signature_failed("cell evidence-key digest mismatch"));
    }
    verify_signature(
        root_key,
        grant.grant_digest.as_bytes(),
        &grant.attestation.signature,
    )?;
    verify_signature(
        transport_key,
        grant.grant_digest.as_bytes(),
        &possession.transport_signature,
    )?;
    verify_signature(
        evidence_key,
        grant.grant_digest.as_bytes(),
        &possession.evidence_signature,
    )?;

    let enrollment_authority = EnrollmentAuthority {
        cell_key: grant.cell_key.clone(),
        trust_profile: grant.trust_profile.clone(),
        cell_public_key_ref: grant.cell_public_key_ref.clone(),
        transport_public_key_ref: grant.transport_public_key_ref.clone(),
        transport_key_digest: grant.transport_key_digest.clone(),
        evidence_public_key_ref: grant.evidence_public_key_ref.clone(),
        evidence_key_digest: grant.evidence_key_digest.clone(),
        internal_endpoint: grant.internal_endpoint.clone(),
        transport_protocol: grant.transport_protocol.clone(),
        capability_grants: grant.capability_grants.clone(),
        slot_capacity: grant.slot_capacity,
        grant_key: grant.grant_key.clone(),
        grant_digest: grant.grant_digest.clone(),
    };
    let proof_key = format!("proof.enrollment.{}", &grant.grant_digest[7..]);
    let proof_body = json!({
        "proof_key": proof_key,
        "environment_key": grant.environment_key,
        "grant_key": grant.grant_key,
        "enrollment_nonce": grant.enrollment_nonce,
        "grant_digest": grant.grant_digest,
        "root_key_id": grant.trust_root_key_id,
        "trust_root_version": grant.trust_root_version,
        "transport_public_key_ref": grant.transport_public_key_ref,
        "evidence_public_key_ref": grant.evidence_public_key_ref,
        "root_signature_verified": true,
        "possession_verified": true,
        "evidence_possession_verified": true,
        "verified_at_unix_ms": now_unix_ms,
        "expires_at_unix_ms": grant.expires_at_unix_ms,
        "authority_revision": grant.authority_revision,
        "enrollment_authority": enrollment_authority.clone(),
    });
    let proof_digest = canonical_sha256(&proof_body)
        .map_err(|_| enrollment_invalid("cell enrollment proof is not canonical"))?;
    Ok(VerifiedCellEnrollmentProof {
        proof_key,
        environment_key: grant.environment_key.clone(),
        grant_key: grant.grant_key.clone(),
        enrollment_nonce: grant.enrollment_nonce.clone(),
        grant_digest: grant.grant_digest.clone(),
        root_key_id: grant.trust_root_key_id.clone(),
        trust_root_version: grant.trust_root_version,
        transport_public_key_ref: grant.transport_public_key_ref.clone(),
        evidence_public_key_ref: grant.evidence_public_key_ref.clone(),
        root_signature_verified: true,
        possession_verified: true,
        evidence_possession_verified: true,
        verified_at_unix_ms: now_unix_ms,
        expires_at_unix_ms: grant.expires_at_unix_ms,
        authority_revision: grant.authority_revision,
        proof_digest,
        enrollment_authority,
    })
}

pub(crate) fn replica_member_residency_digest(
    residency: &ReplicaMemberResidency,
) -> Result<String, CellError> {
    let mut body = serde_json::to_value(residency)
        .map_err(|_| enrollment_invalid("replica residency cannot be serialized"))?;
    let object = body
        .as_object_mut()
        .ok_or_else(|| enrollment_invalid("replica residency is not an object"))?;
    object.remove("residency_digest");
    object.remove("attestation");
    canonical_sha256(&body)
        .map_err(|_| enrollment_invalid("replica residency is not canonical"))
}

pub fn verify_replica_member_residency(
    residency: &ReplicaMemberResidency,
    expected_environment_key: &str,
    expected_transport_key: &BootstrapKeyResolution,
    now_unix_ms: u64,
) -> Result<VerifiedReplicaMemberResidency, CellError> {
    if residency.contract != "cadenza.replica-member-residency"
        || residency.version != "0.1.0"
        || residency.environment_key != expected_environment_key
        || residency.unit_definition_revision == 0
        || residency.assignment_epoch == 0
        || residency.image_epoch == 0
        || now_unix_ms == 0
        || residency.observed_at_unix_ms > now_unix_ms
        || residency.expires_at_unix_ms <= now_unix_ms
        || residency.expires_at_unix_ms <= residency.observed_at_unix_ms
        || residency.expires_at_unix_ms - residency.observed_at_unix_ms > 60_000
        || !matches!(
            residency.status.as_str(),
            "materializing" | "ready" | "draining" | "stopped"
        )
        || !valid_digest(&residency.image_digest)
        || !valid_distribution_key(&residency.unit_key)
        || !valid_distribution_key(&residency.replica_key)
        || !valid_distribution_key(&residency.cell_key)
        || !valid_distribution_key(&residency.cell_generation_key)
        || !valid_distribution_key(&residency.slice_key)
        || !valid_distribution_key(&residency.member_chamber_key)
    {
        return Err(enrollment_invalid("replica residency shape is invalid"));
    }
    if residency.attestation.transport_public_key_ref
        != expected_transport_key.public_key_ref
        || residency.attestation.algorithm != "ed25519"
    {
        return Err(signature_failed("replica residency key identity drifted"));
    }

    let digest = replica_member_residency_digest(residency)?;
    if residency.residency_digest != digest {
        return Err(signature_failed("replica residency digest mismatch"));
    }
    verify_signature(
        expected_transport_key,
        residency.residency_digest.as_bytes(),
        &residency.attestation.signature,
    )?;

    Ok(VerifiedReplicaMemberResidency {
        replica_key: residency.replica_key.clone(),
        unit_key: residency.unit_key.clone(),
        unit_definition_revision: residency.unit_definition_revision,
        assignment_epoch: residency.assignment_epoch,
        cell_key: residency.cell_key.clone(),
        cell_generation_key: residency.cell_generation_key.clone(),
        slice_key: residency.slice_key.clone(),
        member_chamber_key: residency.member_chamber_key.clone(),
        image_digest: residency.image_digest.clone(),
        image_epoch: residency.image_epoch,
        status: residency.status.clone(),
        observed_at_unix_ms: residency.observed_at_unix_ms,
        expires_at_unix_ms: residency.expires_at_unix_ms,
        residency_digest: residency.residency_digest.clone(),
        transport_public_key_ref: residency.attestation.transport_public_key_ref.clone(),
        signature: residency.attestation.signature.clone(),
        signature_verified: true,
    })
}

fn valid_internal_endpoint(endpoint: &str) -> bool {
    let Some((host, port)) = endpoint.rsplit_once(':') else {
        return false;
    };
    let valid_host =
        if let Some(ipv6) = host.strip_prefix('[').and_then(|v| v.strip_suffix(']')) {
            !ipv6.is_empty()
                && ipv6.bytes().all(|byte| {
                    byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte) || byte == b':'
                })
        } else {
            !host.is_empty()
                && host.bytes().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || matches!(byte, b'.' | b'-')
                })
        };
    valid_host
        && !port.starts_with('0')
        && (1..=5).contains(&port.len())
        && port.bytes().all(|byte| byte.is_ascii_digit())
}

fn valid_distribution_key(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 160
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'.' | b'-' | b'_' | b':' | b'/')
        })
}

fn valid_digest(value: &str) -> bool {
    value.len() == 71
        && value.starts_with("sha256:")
        && value[7..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn public_key_der(resolution: &BootstrapKeyResolution) -> Result<Vec<u8>, CellError> {
    if resolution.algorithm != "ed25519" {
        return Err(signature_failed(
            "enrollment public-key algorithm is invalid",
        ));
    }
    base64::engine::general_purpose::STANDARD
        .decode(&resolution.public_key_spki_base64)
        .map_err(|_| signature_failed("enrollment public key is invalid"))
}

fn verify_signature(
    resolution: &BootstrapKeyResolution,
    message: &[u8],
    encoded_signature: &str,
) -> Result<(), CellError> {
    let der = public_key_der(resolution)?;
    const PREFIX: &[u8] = &[
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    let raw: [u8; 32] = der
        .strip_prefix(PREFIX)
        .and_then(|value| value.try_into().ok())
        .ok_or_else(|| signature_failed("enrollment public key is invalid"))?;
    let signature = encoded_signature
        .strip_prefix("base64:")
        .ok_or_else(|| signature_failed("enrollment signature encoding is invalid"))?;
    let signature = base64::engine::general_purpose::STANDARD
        .decode(signature)
        .ok()
        .and_then(|value| Signature::from_slice(&value).ok())
        .ok_or_else(|| signature_failed("enrollment signature is invalid"))?;
    VerifyingKey::from_bytes(&raw)
        .and_then(|key| key.verify(message, &signature))
        .map_err(|_| signature_failed("enrollment signature verification failed"))
}

fn enrollment_invalid(message: impl Into<String>) -> CellError {
    CellError::new(CellFailureCode::IdentityInvalid, message)
}

fn signature_failed(message: impl Into<String>) -> CellError {
    CellError::new(CellFailureCode::SignatureFailed, message)
}

#[cfg(test)]
mod enrollment_tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn verifies_root_authority_and_candidate_key_possession() {
        let root = SigningKey::from_bytes(&[7_u8; 32]);
        let transport = SigningKey::from_bytes(&[9_u8; 32]);
        let evidence = SigningKey::from_bytes(&[10_u8; 32]);
        let root_resolution = resolution("key://root/1", &root);
        let transport_resolution =
            resolution("key://cell/standard/1/transport", &transport);
        let evidence_resolution = resolution("key://cell/standard/1/evidence", &evidence);
        let mut grant = grant(
            &root_resolution,
            &transport_resolution,
            &evidence_resolution,
        );
        grant.grant_digest = grant_digest(&grant);
        grant.attestation.signature = encoded(root.sign(grant.grant_digest.as_bytes()));
        let possession = CandidatePossessionProof {
            transport_public_key_ref: grant.transport_public_key_ref.clone(),
            evidence_public_key_ref: grant.evidence_public_key_ref.clone(),
            algorithm: "ed25519".to_owned(),
            transport_signature: encoded(transport.sign(grant.grant_digest.as_bytes())),
            evidence_signature: encoded(evidence.sign(grant.grant_digest.as_bytes())),
        };

        let proof = verify_cell_enrollment(
            &grant,
            &possession,
            &root_resolution,
            &transport_resolution,
            &evidence_resolution,
            1_000_000,
        )
        .unwrap();
        assert!(proof.root_signature_verified);
        assert!(proof.possession_verified);
        assert!(proof.evidence_possession_verified);
        assert_eq!(proof.enrollment_authority.cell_key, "cell.standard.1");

        let wrong_transport = SigningKey::from_bytes(&[11_u8; 32]);
        let hostile = CandidatePossessionProof {
            transport_signature: encoded(
                wrong_transport.sign(grant.grant_digest.as_bytes()),
            ),
            ..possession
        };
        assert_eq!(
            verify_cell_enrollment(
                &grant,
                &hostile,
                &root_resolution,
                &transport_resolution,
                &evidence_resolution,
                1_000_000,
            )
            .unwrap_err()
            .code,
            CellFailureCode::SignatureFailed
        );
    }

    #[test]
    fn rejects_privileged_standard_cell_grants_before_signature_use() {
        let root = SigningKey::from_bytes(&[7_u8; 32]);
        let transport = SigningKey::from_bytes(&[9_u8; 32]);
        let evidence = SigningKey::from_bytes(&[10_u8; 32]);
        let root_resolution = resolution("key://root/1", &root);
        let transport_resolution =
            resolution("key://cell/standard/1/transport", &transport);
        let evidence_resolution = resolution("key://cell/standard/1/evidence", &evidence);
        let mut grant = grant(
            &root_resolution,
            &transport_resolution,
            &evidence_resolution,
        );
        grant.capability_grants = vec![CapabilityGrant {
            capability_key: "cell_control".to_owned(),
            mode: "admin".to_owned(),
        }];
        let possession = CandidatePossessionProof {
            transport_public_key_ref: grant.transport_public_key_ref.clone(),
            evidence_public_key_ref: grant.evidence_public_key_ref.clone(),
            algorithm: "ed25519".to_owned(),
            transport_signature: "base64:".to_owned(),
            evidence_signature: "base64:".to_owned(),
        };
        assert_eq!(
            verify_cell_enrollment(
                &grant,
                &possession,
                &root_resolution,
                &transport_resolution,
                &evidence_resolution,
                1_000_000,
            )
            .unwrap_err()
            .code,
            CellFailureCode::IdentityInvalid
        );
    }

    #[test]
    fn rejects_noncanonical_enrollment_endpoint() {
        let root = SigningKey::from_bytes(&[7_u8; 32]);
        let transport = SigningKey::from_bytes(&[9_u8; 32]);
        let evidence = SigningKey::from_bytes(&[10_u8; 32]);
        let root_resolution = resolution("key://root/1", &root);
        let transport_resolution =
            resolution("key://cell/standard/1/transport", &transport);
        let evidence_resolution = resolution("key://cell/standard/1/evidence", &evidence);
        let mut grant = grant(
            &root_resolution,
            &transport_resolution,
            &evidence_resolution,
        );
        grant.internal_endpoint = "LOCALHOST:43201".to_owned();
        let possession = CandidatePossessionProof {
            transport_public_key_ref: grant.transport_public_key_ref.clone(),
            evidence_public_key_ref: grant.evidence_public_key_ref.clone(),
            algorithm: "ed25519".to_owned(),
            transport_signature: "base64:".to_owned(),
            evidence_signature: "base64:".to_owned(),
        };

        assert_eq!(
            verify_cell_enrollment(
                &grant,
                &possession,
                &root_resolution,
                &transport_resolution,
                &evidence_resolution,
                1_000_000,
            )
            .unwrap_err()
            .code,
            CellFailureCode::IdentityInvalid
        );
    }

    #[test]
    fn verifies_transport_signed_residency_and_rejects_expiry_and_forgery() {
        let transport = SigningKey::from_bytes(&[9_u8; 32]);
        let transport_resolution =
            resolution("key://cell/standard/1/transport", &transport);
        let mut residency = residency(&transport_resolution);
        residency.residency_digest = residency_digest(&residency);
        residency.attestation.signature =
            encoded(transport.sign(residency.residency_digest.as_bytes()));

        let verified = verify_replica_member_residency(
            &residency,
            "environment.local.primary",
            &transport_resolution,
            1_000_000,
        )
        .unwrap();
        assert!(verified.signature_verified);
        assert_eq!(verified.replica_key, "replica.orders.1");

        assert_eq!(
            verify_replica_member_residency(
                &residency,
                "environment.local.primary",
                &transport_resolution,
                residency.expires_at_unix_ms,
            )
            .unwrap_err()
            .code,
            CellFailureCode::IdentityInvalid
        );

        let hostile = SigningKey::from_bytes(&[11_u8; 32]);
        residency.attestation.signature =
            encoded(hostile.sign(residency.residency_digest.as_bytes()));
        assert_eq!(
            verify_replica_member_residency(
                &residency,
                "environment.local.primary",
                &transport_resolution,
                1_000_000,
            )
            .unwrap_err()
            .code,
            CellFailureCode::SignatureFailed
        );
    }

    fn grant(
        root: &BootstrapKeyResolution,
        transport: &BootstrapKeyResolution,
        evidence: &BootstrapKeyResolution,
    ) -> CellEnrollmentGrant {
        let transport_der = base64::engine::general_purpose::STANDARD
            .decode(&transport.public_key_spki_base64)
            .unwrap();
        let evidence_der = base64::engine::general_purpose::STANDARD
            .decode(&evidence.public_key_spki_base64)
            .unwrap();
        CellEnrollmentGrant {
            contract: "cadenza.cell-enrollment-grant".to_owned(),
            version: "0.1.0".to_owned(),
            grant_key: "grant.cell.standard.1".to_owned(),
            enrollment_nonce: "nonce.cell.standard.1".to_owned(),
            environment_key: "environment.local.primary".to_owned(),
            authority_revision: 3,
            trust_root_key_id: "root.environment.local.primary.1".to_owned(),
            trust_root_version: 1,
            trust_root_public_key_ref: root.public_key_ref.clone(),
            cell_key: "cell.standard.1".to_owned(),
            trust_profile: "standard".to_owned(),
            cell_public_key_ref: "key://cell/standard/1/control".to_owned(),
            transport_public_key_ref: transport.public_key_ref.clone(),
            transport_key_digest: format!(
                "sha256:{}",
                hex::encode(Sha256::digest(transport_der))
            ),
            evidence_public_key_ref: evidence.public_key_ref.clone(),
            evidence_key_digest: format!(
                "sha256:{}",
                hex::encode(Sha256::digest(evidence_der))
            ),
            internal_endpoint: "127.0.0.1:43201".to_owned(),
            transport_protocol: "cadenza-cell-tls-v0".to_owned(),
            capability_grants: vec![CapabilityGrant {
                capability_key: "network_client".to_owned(),
                mode: "use".to_owned(),
            }],
            slot_capacity: 1,
            issued_at_unix_ms: 999_000,
            expires_at_unix_ms: 1_001_000,
            grant_digest: format!("sha256:{}", "0".repeat(64)),
            attestation: EnrollmentAttestation {
                signing_key_id: "root.environment.local.primary.1".to_owned(),
                algorithm: "ed25519".to_owned(),
                signature: "base64:".to_owned(),
            },
        }
    }

    fn residency(transport: &BootstrapKeyResolution) -> ReplicaMemberResidency {
        ReplicaMemberResidency {
            contract: "cadenza.replica-member-residency".to_owned(),
            version: "0.1.0".to_owned(),
            environment_key: "environment.local.primary".to_owned(),
            unit_key: "unit.orders".to_owned(),
            replica_key: "replica.orders.1".to_owned(),
            unit_definition_revision: 1,
            assignment_epoch: 1,
            cell_key: "cell.standard.1".to_owned(),
            cell_generation_key: "cell-generation.standard.1.1".to_owned(),
            slice_key: "slice.business.orders".to_owned(),
            member_chamber_key: "chamber.orders.1".to_owned(),
            image_digest: format!("sha256:{}", "a".repeat(64)),
            image_epoch: 1,
            status: "ready".to_owned(),
            observed_at_unix_ms: 999_000,
            expires_at_unix_ms: 1_001_000,
            residency_digest: format!("sha256:{}", "0".repeat(64)),
            attestation: ResidencyAttestation {
                transport_public_key_ref: transport.public_key_ref.clone(),
                algorithm: "ed25519".to_owned(),
                signature: "base64:".to_owned(),
            },
        }
    }

    fn residency_digest(residency: &ReplicaMemberResidency) -> String {
        let mut value = serde_json::to_value(residency).unwrap();
        let body = value.as_object_mut().unwrap();
        body.remove("residency_digest");
        body.remove("attestation");
        canonical_sha256(&value).unwrap()
    }

    fn grant_digest(grant: &CellEnrollmentGrant) -> String {
        let mut value = serde_json::to_value(grant).unwrap();
        let body = value.as_object_mut().unwrap();
        body.remove("grant_digest");
        body.remove("attestation");
        canonical_sha256(&value).unwrap()
    }

    fn resolution(reference: &str, key: &SigningKey) -> BootstrapKeyResolution {
        let mut spki = vec![
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        spki.extend_from_slice(key.verifying_key().as_bytes());
        BootstrapKeyResolution {
            public_key_ref: reference.to_owned(),
            algorithm: "ed25519".to_owned(),
            public_key_spki_base64: base64::engine::general_purpose::STANDARD
                .encode(spki),
        }
    }

    fn encoded(signature: Signature) -> String {
        format!(
            "base64:{}",
            base64::engine::general_purpose::STANDARD.encode(signature.to_bytes())
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityGrant {
    pub capability_key: String,
    pub mode: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistributionCell {
    pub environment_key: String,
    pub cell_key: String,
    pub trust_profile: String,
    pub cell_public_key_ref: String,
    pub transport_public_key_ref: String,
    pub transport_key_digest: String,
    pub evidence_public_key_ref: String,
    pub evidence_key_digest: String,
    pub internal_endpoint: String,
    pub transport_protocol: String,
    pub capability_grants: Vec<CapabilityGrant>,
    pub slot_capacity: u64,
    pub status: String,
    pub enrolled_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeResponsibility {
    pub kind: String,
    pub key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeSliceProjection {
    pub environment_key: String,
    pub slice_key: String,
    pub object_key: String,
    pub version_key: String,
    pub lane: String,
    pub trust_profile: String,
    pub artifact_key: String,
    pub artifact_digest: String,
    pub artifact_handler_key: String,
    pub artifact_provenance_ref: String,
    pub runtime_id: String,
    pub adapter_version: String,
    pub activation_policy_ref: String,
    pub runtime_support_digest: String,
    pub required_capabilities: Vec<CapabilityGrant>,
    pub responsibilities: Vec<RuntimeResponsibility>,
    pub artifact_revoked: bool,
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicaResidencyProjection {
    pub cell_generation_key: String,
    pub member_chamber_key: String,
    pub image_digest: String,
    pub image_epoch: u64,
    pub status: String,
    pub observed_at: String,
    pub expires_at: String,
    pub residency_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicaMemberProjection {
    pub slice_key: String,
    pub role: String,
    pub source: RuntimeSliceProjection,
    pub residency: Option<ReplicaResidencyProjection>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicaDistributionProjection {
    pub environment_key: String,
    pub replica_key: String,
    pub unit_key: String,
    pub unit_definition_revision: u64,
    pub assignment_epoch: u64,
    pub assignment_state: String,
    pub cell: DistributionCell,
    pub members: Vec<ReplicaMemberProjection>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteMember {
    pub route_member_key: String,
    pub unit_key: String,
    pub unit_definition_revision: u64,
    pub replica_key: String,
    pub assignment_epoch: u64,
    pub cell_key: String,
    pub cell_generation_key: String,
    pub slice_key: String,
    pub lane: ChamberLane,
    pub member_chamber_key: String,
    pub image_digest: String,
    pub image_epoch: u64,
    pub responsibility_kind: String,
    pub responsibility_key: String,
    pub route_epoch: u64,
    pub valid_until_unix_ms: u64,
}

pub trait DistributionAuthorityReader {
    fn read_cell(
        &self,
        environment_key: &str,
        cell_key: &str,
    ) -> Result<DistributionCell, CellError>;

    fn cell_generation_is_current_ready(
        &self,
        environment_key: &str,
        cell_key: &str,
        cell_generation_key: &str,
        at_unix_ms: u64,
    ) -> Result<bool, CellError>;

    fn read_runtime_slice(
        &self,
        environment_key: &str,
        slice_key: &str,
    ) -> Result<RuntimeSliceProjection, CellError>;

    fn read_replica_projection(
        &self,
        environment_key: &str,
        replica_key: &str,
    ) -> Result<ReplicaDistributionProjection, CellError>;

    fn read_route_members(
        &self,
        environment_key: &str,
        responsibility_kind: &str,
        responsibility_key: &str,
        route_epoch: u64,
    ) -> Result<Vec<RouteMember>, CellError>;
}
