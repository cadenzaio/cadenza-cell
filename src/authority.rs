use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use cadenza_chamber::{
    canonical_bytes, verify_prebuilt_artifact, ActivationAuthority,
    ActivationAuthorityReader, AuthorityAccessBroker, AuthorityAccessRequest,
    AuthorityGatewayInvocation, ChamberError, ChamberFailureCode, ResolvedArtifact,
    RuntimeImageManifest,
};
use serde_json::Value;

pub trait AuthorityGatewayProvider {
    fn invoke_gateway(
        &mut self,
        invocation: &AuthorityGatewayInvocation,
    ) -> Result<Value, ChamberError>;
}

pub struct CellAuthoritySession<R, P> {
    reader: R,
    provider: P,
    binding: AuthoritySessionBinding,
}

impl<R, P> CellAuthoritySession<R, P>
where
    R: ActivationAuthorityReader,
    P: AuthorityGatewayProvider,
{
    pub fn establish(
        reader: R,
        provider: P,
        image: &RuntimeImageManifest,
        artifact: &ResolvedArtifact,
        slice_key: &str,
    ) -> Result<Self, ChamberError> {
        if slice_key.is_empty() {
            return Err(denied("authority session slice identity is empty"));
        }
        let verified_artifact = verify_prebuilt_artifact(image, artifact)?;
        let authority = reader
            .read_activation_authority(&image.chamber.environment_key, slice_key)?;
        let mount = image
            .capabilities
            .iter()
            .find(|item| {
                item.capability_key == "authority_access" && item.mode == "admin"
            })
            .ok_or_else(|| denied("runtime image has no authority_access/admin mount"))?;
        let primitives = verified_artifact
            .primitive_definitions
            .into_iter()
            .map(|primitive| {
                (
                    primitive.operation,
                    (
                        primitive.primitive_definition_key,
                        primitive.primitive_version_key,
                    ),
                )
            })
            .collect::<BTreeMap<_, _>>();
        if primitives.len() != 19 {
            return Err(denied(
                "authority session requires the complete fixed-operation artifact catalog",
            ));
        }
        let binding = AuthoritySessionBinding {
            environment_key: image.chamber.environment_key.clone(),
            capability_mount_key: mount.mount_ref.clone(),
            cell_key: image.chamber.cell_key.clone(),
            chamber_key: image.chamber.chamber_key.clone(),
            image_digest: image.image_digest.clone(),
            image_epoch: image.chamber.image_epoch,
            source_authority_revision: image.source_authority_revision,
            trust_root_key_id: authority.trust_root_key_id.clone(),
            trust_root_version: authority.trust_root_version,
            trust_root_public_key_ref: authority.trust_root_public_key_ref.clone(),
            cell_public_key_ref: authority.cell_public_key_ref.clone(),
            cell_trust_profile: authority.cell_trust_profile.clone(),
            slice_trust_profile: image.trust_profile.clone(),
            slice_key: authority.slice_key.clone(),
            slice_version_key: authority.slice_version_key.clone(),
            artifact_key: image.artifact.artifact_key.clone(),
            artifact_digest: image.artifact.artifact_digest.clone(),
            runtime_id: image.runtime.runtime_id.clone(),
            adapter_version: image.runtime.adapter_version.clone(),
            activation_policy_ref: authority.activation_policy_ref.clone(),
            primitives,
        };
        validate_current_authority(&binding, &authority, true)?;
        Ok(Self {
            reader,
            provider,
            binding,
        })
    }
}

impl<R, P> AuthorityAccessBroker for CellAuthoritySession<R, P>
where
    R: ActivationAuthorityReader,
    P: AuthorityGatewayProvider,
{
    fn invoke(
        &mut self,
        request: &AuthorityAccessRequest,
    ) -> Result<Value, ChamberError> {
        validate_request(&self.binding, request)?;
        let current = self.reader.read_activation_authority(
            &self.binding.environment_key,
            &self.binding.slice_key,
        )?;
        validate_current_authority(&self.binding, &current, false)?;
        let invocation = AuthorityGatewayInvocation {
            contract: "cadenza.authority-gateway-invocation".to_owned(),
            version: "0.1.0".to_owned(),
            request_key: request.request_key.clone(),
            idempotency_key: request.idempotency_key.clone(),
            operation: request.operation.clone(),
            environment_key: request.environment_key.clone(),
            capability_mount_key: request.capability_mount_key.clone(),
            capability_key: request.capability_key.clone(),
            capability_mode: request.capability_mode.clone(),
            cell_key: request.cell_key.clone(),
            chamber_key: request.chamber_key.clone(),
            image_digest: request.image_digest.clone(),
            image_epoch: request.image_epoch,
            primitive_definition_key: request.primitive_definition_key.clone(),
            primitive_version_key: request.primitive_version_key.clone(),
            subject_object_key: request.subject_object_key.clone(),
            runtime_principal_object_key: request.runtime_principal_object_key.clone(),
            authority_revision: current.authority_revision,
            deadline_unix_ms: request.deadline_unix_ms,
            maximum_result_bytes: request.maximum_result_bytes,
            payload: request.payload.clone(),
        };
        let result = self.provider.invoke_gateway(&invocation)?;
        validate_result(&self.binding, &invocation, &result)?;
        Ok(result)
    }
}

struct AuthoritySessionBinding {
    environment_key: String,
    capability_mount_key: String,
    cell_key: String,
    chamber_key: String,
    image_digest: String,
    image_epoch: u64,
    source_authority_revision: u64,
    trust_root_key_id: String,
    trust_root_version: u64,
    trust_root_public_key_ref: String,
    cell_public_key_ref: String,
    cell_trust_profile: String,
    slice_trust_profile: String,
    slice_key: String,
    slice_version_key: String,
    artifact_key: String,
    artifact_digest: String,
    runtime_id: String,
    adapter_version: String,
    activation_policy_ref: String,
    primitives: BTreeMap<String, (String, String)>,
}

fn validate_request(
    binding: &AuthoritySessionBinding,
    request: &AuthorityAccessRequest,
) -> Result<(), ChamberError> {
    let primitive = binding
        .primitives
        .get(&request.operation)
        .ok_or_else(|| denied("authority operation is not in the verified catalog"))?;
    let identities = [
        request.request_key.as_str(),
        request.idempotency_key.as_str(),
        request.subject_object_key.as_str(),
        request.runtime_principal_object_key.as_str(),
    ];
    if request.environment_key != binding.environment_key
        || request.capability_mount_key != binding.capability_mount_key
        || request.capability_key != "authority_access"
        || request.capability_mode != "admin"
        || request.cell_key != binding.cell_key
        || request.chamber_key != binding.chamber_key
        || request.image_digest != binding.image_digest
        || request.image_epoch != binding.image_epoch
        || request.primitive_definition_key != primitive.0
        || request.primitive_version_key != primitive.1
        || identities.iter().any(|value| !valid_identity(value))
        || request.deadline_unix_ms <= unix_millis()?
        || request.maximum_result_bytes == 0
        || request.maximum_result_bytes > 1_048_576
        || !request.payload.is_object()
        || canonical_bytes(&request.payload)?.len() > 1_048_576
    {
        return Err(denied(
            "authority request differs from the active cell session binding",
        ));
    }
    Ok(())
}

fn validate_current_authority(
    binding: &AuthoritySessionBinding,
    current: &ActivationAuthority,
    establishing: bool,
) -> Result<(), ChamberError> {
    if current.environment_key != binding.environment_key
        || current.trust_root_key_id != binding.trust_root_key_id
        || current.trust_root_version != binding.trust_root_version
        || current.trust_root_public_key_ref != binding.trust_root_public_key_ref
        || current.cell_key != binding.cell_key
        || current.cell_public_key_ref != binding.cell_public_key_ref
        || current.cell_trust_profile != binding.cell_trust_profile
        || current.slice_trust_profile != binding.slice_trust_profile
        || current.slice_key != binding.slice_key
        || current.slice_version_key != binding.slice_version_key
        || current.artifact_key != binding.artifact_key
        || current.artifact_digest != binding.artifact_digest
        || current.runtime_id != binding.runtime_id
        || current.adapter_version != binding.adapter_version
        || current.activation_policy_ref != binding.activation_policy_ref
    {
        return Err(ChamberError::new(
            ChamberFailureCode::TrustMismatch,
            "current authority identity differs from the active cell session",
        ));
    }
    let revision_valid = if establishing {
        current.authority_revision == binding.source_authority_revision
    } else {
        current.authority_revision >= binding.source_authority_revision
    };
    if !revision_valid {
        return Err(ChamberError::new(
            ChamberFailureCode::AuthorityStale,
            "current authority revision predates the active cell session",
        ));
    }
    if current.trust_root_status != "active"
        || current.cell_status != "active"
        || current.slice_status != "active"
        || !current.activation_allowed
        || current.artifact_revoked
    {
        return Err(ChamberError::new(
            ChamberFailureCode::AuthorityRevoked,
            "current authority no longer permits the active cell session",
        ));
    }
    Ok(())
}

fn validate_result(
    binding: &AuthoritySessionBinding,
    invocation: &AuthorityGatewayInvocation,
    result: &Value,
) -> Result<(), ChamberError> {
    let value = result.as_object().ok_or_else(|| {
        ChamberError::new(
            ChamberFailureCode::AdapterProtocolInvalid,
            "authority provider result is not an object",
        )
    })?;
    let before = value
        .get("authority_revision_before")
        .and_then(Value::as_u64);
    let after = value
        .get("authority_revision_after")
        .and_then(Value::as_u64);
    if value.get("contract").and_then(Value::as_str)
        != Some("cadenza.authority-gateway-result")
        || value.get("version").and_then(Value::as_str) != Some("0.1.0")
        || value.get("request_key").and_then(Value::as_str)
            != Some(invocation.request_key.as_str())
        || value.get("idempotency_key").and_then(Value::as_str)
            != Some(invocation.idempotency_key.as_str())
        || value.get("operation").and_then(Value::as_str)
            != Some(invocation.operation.as_str())
        || before.is_none_or(|revision| {
            revision < binding.source_authority_revision
                || revision > invocation.authority_revision
        })
        || after != before.and_then(|revision| revision.checked_add(1))
        || canonical_bytes(result)?.len()
            > usize::try_from(invocation.maximum_result_bytes).unwrap_or(usize::MAX)
    {
        return Err(ChamberError::new(
            ChamberFailureCode::AdapterProtocolInvalid,
            "authority provider result differs from its cell-authored invocation",
        ));
    }
    Ok(())
}

fn valid_identity(value: &str) -> bool {
    !value.is_empty() && value.len() <= 256 && !value.chars().any(char::is_whitespace)
}

fn unix_millis() -> Result<u64, ChamberError> {
    let milliseconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| {
            ChamberError::new(
                ChamberFailureCode::HostUnavailable,
                "host clock is before the Unix epoch",
            )
        })?
        .as_millis();
    u64::try_from(milliseconds).map_err(|_| {
        ChamberError::new(
            ChamberFailureCode::HostUnavailable,
            "host clock exceeds authority deadline representation",
        )
    })
}

fn denied(message: impl Into<String>) -> ChamberError {
    ChamberError::new(ChamberFailureCode::CapabilityDenied, message)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use cadenza_chamber::{
        ActivationAuthority, ActivationAuthorityProofKind, ActivationAuthorityReader,
        ArtifactReference, AuthorityAccessBroker, AuthorityAccessRequest,
        AuthorityGatewayInvocation, CapabilityMount, ChamberError, ChamberIdentity,
        ChamberLane, MaterializationPlan, ResolvedArtifact, RuntimeComponentDigests,
        RuntimeImageManifest, RuntimeRequirement, RuntimeSupportManifest,
    };
    use serde_json::{json, Value};
    use sha2::{Digest, Sha256};

    use super::{
        AuthorityGatewayProvider, AuthoritySessionBinding, CellAuthoritySession,
    };

    struct Reader {
        authority: RefCell<ActivationAuthority>,
    }

    impl ActivationAuthorityReader for Reader {
        fn read_activation_authority(
            &self,
            _: &str,
            _: &str,
        ) -> Result<ActivationAuthority, ChamberError> {
            Ok(self.authority.borrow().clone())
        }
    }

    #[derive(Default)]
    struct Provider {
        invocations: Vec<AuthorityGatewayInvocation>,
    }

    impl AuthorityGatewayProvider for Provider {
        fn invoke_gateway(
            &mut self,
            invocation: &AuthorityGatewayInvocation,
        ) -> Result<Value, ChamberError> {
            self.invocations.push(invocation.clone());
            Ok(json!({
                "contract": "cadenza.authority-gateway-result",
                "version": "0.1.0",
                "request_key": invocation.request_key,
                "idempotency_key": invocation.idempotency_key,
                "operation": invocation.operation,
                "execution_started": true,
                "outcome": "committed",
                "authority_revision_before": invocation.authority_revision,
                "authority_revision_after": invocation.authority_revision + 1,
                "result": {},
                "evidence_key": "evidence.authority.test.0001"
            }))
        }
    }

    #[test]
    fn cell_enriches_each_request_with_fresh_current_authority() {
        let mut session = session();
        session.invoke(&request()).unwrap();
        session.reader.authority.borrow_mut().authority_revision = 8;
        session.invoke(&request()).unwrap();

        assert_eq!(session.provider.invocations.len(), 2);
        assert_eq!(session.provider.invocations[0].authority_revision, 7);
        assert_eq!(session.provider.invocations[1].authority_revision, 8);
    }

    #[test]
    fn establishes_from_the_real_verified_gateway_catalog() {
        let bytes =
            include_bytes!("../contracts/fixtures/authority-gateway-v0.json").to_vec();
        let artifact_digest = format!("sha256:{}", hex::encode(Sha256::digest(&bytes)));
        let artifact = ResolvedArtifact {
            reference: ArtifactReference {
                artifact_key: "artifact.cadenza.authority-gateway".to_owned(),
                artifact_digest: artifact_digest.clone(),
                handler_key: "authority-gateway-v0".to_owned(),
            },
            bytes,
            provenance_ref: "test://authority-gateway-v0".to_owned(),
        };
        let mut current = authority();
        current.authority_revision = 7;
        current.artifact_digest = artifact_digest.clone();
        let reader = Reader {
            authority: RefCell::new(current),
        };
        let image = RuntimeImageManifest {
            contract: "cadenza.chamber-image".to_owned(),
            version: "0.2.0".to_owned(),
            chamber: ChamberIdentity {
                chamber_key: "chamber.test.1".to_owned(),
                cell_key: "cell.test.1".to_owned(),
                cell_generation_key: "cell-generation.test.0001".to_owned(),
                environment_key: "environment.test".to_owned(),
                lane: ChamberLane::TrustedControl,
                image_revision: 1,
                image_epoch: 1,
                authority_revision: 7,
                projection_revision: 1,
            },
            authority_proof_kind: ActivationAuthorityProofKind::BootstrapHandoff,
            authority_proof_key: "handoff.environment.test.0001".to_owned(),
            authority_proof_digest: digest('c'),
            authority_evidence_chain_digest: Some(digest('d')),
            source_authority_revision: 7,
            source_slice_key: "slice.authority-access.v1".to_owned(),
            source_slice_object_key: "slice.authority-access".to_owned(),
            source_slice_version_key: "version.slice.authority-access.0001".to_owned(),
            trust_profile: "trusted_control".to_owned(),
            runtime: RuntimeRequirement {
                runtime_id: "cadenza.runtime.typescript".to_owned(),
                language_id: "typescript".to_owned(),
                adapter_version: "0.1.0".to_owned(),
                isolation: "chamber_process".to_owned(),
                execution_evidence_policy: Default::default(),
            },
            runtime_components: RuntimeComponentDigests {
                chamber_artifact_digest: digest('2'),
                node_artifact_digest: digest('3'),
                core_artifact_digest: digest('e'),
                adapter_artifact_digest: digest('f'),
                dependency_lock_digest: digest('1'),
            },
            artifact: artifact.reference.clone(),
            artifact_provenance_ref: artifact.provenance_ref.clone(),
            capabilities: vec![CapabilityMount {
                capability_key: "authority_access".to_owned(),
                mode: "admin".to_owned(),
                mount_ref: "mount://authority/admin".to_owned(),
            }],
            runtime_support: RuntimeSupportManifest {
                implementation_digest: digest('f'),
                support_slice_keys: vec![],
                signal_forwarders: vec![],
                target_proxies: vec![],
                capability_facades: vec![],
            },
            generated_actor_owner_endpoints: vec![],
            materialization: MaterializationPlan::PrebuiltArtifact {
                handler_key: "authority-gateway-v0".to_owned(),
            },
            image_digest: digest('a'),
        };

        let session = CellAuthoritySession::establish(
            reader,
            Provider::default(),
            &image,
            &artifact,
            "slice.authority-access.v0",
        )
        .unwrap();

        assert_eq!(session.binding.primitives.len(), 19);
    }

    #[test]
    fn cell_rejects_runtime_and_current_authority_drift_before_provider_use() {
        let mut session = session();
        let mut hostile = request();
        hostile.image_digest = digest('f');
        assert!(session.invoke(&hostile).is_err());
        assert!(session.provider.invocations.is_empty());

        session.reader.authority.borrow_mut().artifact_revoked = true;
        assert!(session.invoke(&request()).is_err());
        assert!(session.provider.invocations.is_empty());
    }

    fn session() -> CellAuthoritySession<Reader, Provider> {
        CellAuthoritySession {
            reader: Reader {
                authority: RefCell::new(authority()),
            },
            provider: Provider::default(),
            binding: binding(),
        }
    }

    fn binding() -> AuthoritySessionBinding {
        AuthoritySessionBinding {
            environment_key: "environment.test".to_owned(),
            capability_mount_key: "mount://authority/admin".to_owned(),
            cell_key: "cell.test.1".to_owned(),
            chamber_key: "chamber.test.1".to_owned(),
            image_digest: digest('a'),
            image_epoch: 1,
            source_authority_revision: 7,
            trust_root_key_id: "key.root.1".to_owned(),
            trust_root_version: 1,
            trust_root_public_key_ref: "keyref://root/1".to_owned(),
            cell_public_key_ref: "keyref://cell/1".to_owned(),
            cell_trust_profile: "trusted_control".to_owned(),
            slice_trust_profile: "trusted_control".to_owned(),
            slice_key: "slice.authority-access.v0".to_owned(),
            slice_version_key: "version.slice.authority-access.0001".to_owned(),
            artifact_key: "artifact.cadenza.authority-gateway".to_owned(),
            artifact_digest: digest('b'),
            runtime_id: "cadenza.runtime.typescript".to_owned(),
            adapter_version: "0.1.0".to_owned(),
            activation_policy_ref: "policy.activate".to_owned(),
            primitives: [(
                "Tag.RecomputeEffectiveForObject".to_owned(),
                (
                    "task.authority.tag.recompute-effective-for-object".to_owned(),
                    "version.task.authority.tag.recompute-effective-for-object.0001"
                        .to_owned(),
                ),
            )]
            .into_iter()
            .collect(),
        }
    }

    fn authority() -> ActivationAuthority {
        ActivationAuthority {
            environment_key: "environment.test".to_owned(),
            authority_revision: 7,
            trust_root_key_id: "key.root.1".to_owned(),
            trust_root_version: 1,
            trust_root_public_key_ref: "keyref://root/1".to_owned(),
            trust_root_status: "active".to_owned(),
            cell_key: "cell.test.1".to_owned(),
            cell_public_key_ref: "keyref://cell/1".to_owned(),
            cell_trust_profile: "trusted_control".to_owned(),
            cell_status: "active".to_owned(),
            slice_key: "slice.authority-access.v0".to_owned(),
            slice_trust_profile: "trusted_control".to_owned(),
            slice_version_key: "version.slice.authority-access.0001".to_owned(),
            slice_status: "active".to_owned(),
            artifact_key: "artifact.cadenza.authority-gateway".to_owned(),
            artifact_digest: digest('b'),
            runtime_id: "cadenza.runtime.typescript".to_owned(),
            adapter_version: "0.1.0".to_owned(),
            activation_policy_ref: "policy.activate".to_owned(),
            activation_allowed: true,
            artifact_revoked: false,
            activation_assignment: None,
        }
    }

    fn request() -> AuthorityAccessRequest {
        AuthorityAccessRequest {
            request_key: "request.test.0001".to_owned(),
            idempotency_key: "idempotency.test.0001".to_owned(),
            operation: "Tag.RecomputeEffectiveForObject".to_owned(),
            environment_key: "environment.test".to_owned(),
            capability_mount_key: "mount://authority/admin".to_owned(),
            capability_key: "authority_access".to_owned(),
            capability_mode: "admin".to_owned(),
            cell_key: "cell.test.1".to_owned(),
            chamber_key: "chamber.test.1".to_owned(),
            image_digest: digest('a'),
            image_epoch: 1,
            primitive_definition_key: "task.authority.tag.recompute-effective-for-object"
                .to_owned(),
            primitive_version_key:
                "version.task.authority.tag.recompute-effective-for-object.0001"
                    .to_owned(),
            subject_object_key: "actor.subject".to_owned(),
            runtime_principal_object_key: "actor.runtime".to_owned(),
            deadline_unix_ms: u64::MAX,
            maximum_result_bytes: 65_536,
            payload: json!({"object_key": "object.target"}),
        }
    }

    fn digest(character: char) -> String {
        format!("sha256:{}", character.to_string().repeat(64))
    }
}
