use base64::Engine;
use cadenza_chamber::{
    canonical_bytes, derive_execution_key, CapabilityFacadeBroker,
    CapabilityFacadeInvocation, ChamberError, ChamberFailureCode, ChamberLane,
    RuntimeImageManifest,
};
use serde::Deserialize;
use serde_json::{json, Value};

pub trait ReconciliationControlAuthority {
    fn invoke_control(
        &mut self,
        operation: &str,
        request: &Value,
    ) -> Result<Value, ChamberError>;
}

pub struct ReconciliationControlProvider<P> {
    provider: P,
    image: RuntimeImageManifest,
}

impl<P> ReconciliationControlProvider<P> {
    pub fn new(provider: P, image: RuntimeImageManifest) -> Result<Self, ChamberError> {
        if image.source_slice_key != "slice.meta.reconciliation-stem.v0"
            || image.trust_profile != "privileged"
            || image.chamber.lane != ChamberLane::TrustedControl
            || !image.capabilities.iter().any(|mount| {
                mount.capability_key == "reconciliation_control" && mount.mode == "use"
            })
        {
            return Err(denied(
                "reconciliation provider requires the exact privileged stem image",
            ));
        }
        Ok(Self { provider, image })
    }

    fn validate_invocation(
        &self,
        invocation: &CapabilityFacadeInvocation,
    ) -> Result<(), ChamberError> {
        let descriptor =
            self.image
                .runtime_support
                .capability_facades
                .iter()
                .find(|descriptor| {
                    descriptor.generated_task_key == invocation.generated_task_key
                });
        let mount = self.image.capabilities.iter().find(|mount| {
            mount.capability_key == invocation.capability_key
                && mount.mode == invocation.capability_mode
                && mount.mount_ref == invocation.capability_mount_ref
        });
        if invocation.environment_key != self.image.chamber.environment_key
            || invocation.cell_key != self.image.chamber.cell_key
            || invocation.cell_generation_key != self.image.chamber.cell_generation_key
            || invocation.chamber_key != self.image.chamber.chamber_key
            || invocation.image_digest != self.image.image_digest
            || invocation.image_epoch != self.image.chamber.image_epoch
            || invocation.source_slice_key != self.image.source_slice_key
            || invocation.capability_key != "reconciliation_control"
            || invocation.capability_mode != "use"
            || !invocation.payload.is_object()
            || descriptor.is_none_or(|descriptor| {
                descriptor.intent_name != invocation.intent_name
                    || descriptor.capability_key != invocation.capability_key
                    || descriptor.mode != invocation.capability_mode
                    || descriptor.operation != invocation.operation
                    || descriptor.maximum_result_bytes != invocation.maximum_result_bytes
            })
            || mount.is_none()
        {
            return Err(denied(
                "reconciliation invocation differs from active image authority",
            ));
        }
        Ok(())
    }

    fn request(
        &self,
        invocation: &CapabilityFacadeInvocation,
    ) -> Result<Value, ChamberError> {
        let request_key = derive_execution_key(
            "request-reconciliation",
            &json!({"idempotency_key": invocation.idempotency_key}),
        )?;
        let payload = match invocation.operation.as_str() {
            "read_work" | "issue_snapshot" => {
                let input: LeaseInput = parse(&invocation.payload)?;
                lease_payload(&self.image, input.lease_epoch)
            }
            "renew_lease" => {
                let input: RenewInput = parse(&invocation.payload)?;
                lease_payload(&self.image, input.lease_epoch)
                    .as_object()
                    .cloned()
                    .map(|mut payload| {
                        payload.insert(
                            "requested_duration_ms".to_owned(),
                            json!(input.requested_duration_ms),
                        );
                        Value::Object(payload)
                    })
                    .ok_or_else(|| denied("reconciliation lease payload is invalid"))?
            }
            "commit_plan" => {
                let input: CommitPlanInput = parse(&invocation.payload)?;
                let canonical = canonical_bytes(&input.plan)?;
                let mut payload = lease_payload(&self.image, input.lease_epoch)
                    .as_object()
                    .cloned()
                    .ok_or_else(|| denied("reconciliation lease payload is invalid"))?;
                payload.insert("plan".to_owned(), input.plan);
                payload.insert(
                    "canonical_base64".to_owned(),
                    json!(base64::engine::general_purpose::STANDARD.encode(canonical)),
                );
                Value::Object(payload)
            }
            "record_action_failure" | "close_action" => {
                let input: ActionOutcomeInput = parse(&invocation.payload)?;
                let mut payload = lease_payload(&self.image, input.lease_epoch)
                    .as_object()
                    .cloned()
                    .ok_or_else(|| denied("reconciliation lease payload is invalid"))?;
                payload.insert("plan_key".to_owned(), json!(input.plan_key));
                payload.insert("action_key".to_owned(), json!(input.action_key));
                payload.insert("reason_code".to_owned(), json!(input.reason_code));
                Value::Object(payload)
            }
            _ => return Err(denied("reconciliation operation is not implemented")),
        };
        Ok(json!({
            "contract": "cadenza.reconciliation-operation-request",
            "version": "0.1.0",
            "request_key": request_key,
            "idempotency_key": invocation.idempotency_key,
            "operation": invocation.operation,
            "environment_key": self.image.chamber.environment_key,
            "deadline_unix_ms": invocation.deadline_unix_ms,
            "payload": payload,
        }))
    }
}

impl<P: ReconciliationControlAuthority> CapabilityFacadeBroker
    for ReconciliationControlProvider<P>
{
    fn invoke(
        &mut self,
        invocation: &CapabilityFacadeInvocation,
    ) -> Result<Value, ChamberError> {
        self.validate_invocation(invocation)?;
        let request = self.request(invocation)?;
        let result = self
            .provider
            .invoke_control(&invocation.operation, &request)?;
        if !result.is_object()
            || u64::try_from(canonical_bytes(&result)?.len()).unwrap_or(u64::MAX)
                > invocation.maximum_result_bytes
        {
            return Err(ChamberError::new(
                ChamberFailureCode::AdapterProtocolInvalid,
                "reconciliation provider result exceeds image authority",
            ));
        }
        Ok(result)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LeaseInput {
    lease_epoch: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RenewInput {
    lease_epoch: u64,
    requested_duration_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CommitPlanInput {
    lease_epoch: u64,
    plan: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ActionOutcomeInput {
    lease_epoch: u64,
    plan_key: String,
    action_key: String,
    reason_code: String,
}

fn lease_payload(image: &RuntimeImageManifest, lease_epoch: u64) -> Value {
    json!({
        "lease_epoch": lease_epoch,
        "owner_cell_key": image.chamber.cell_key,
        "owner_cell_generation_key": image.chamber.cell_generation_key,
    })
}

fn parse<T: for<'de> Deserialize<'de>>(value: &Value) -> Result<T, ChamberError> {
    serde_json::from_value(value.clone()).map_err(|_| {
        ChamberError::new(
            ChamberFailureCode::AdapterProtocolInvalid,
            "reconciliation capability payload is invalid",
        )
    })
}

fn denied(message: impl Into<String>) -> ChamberError {
    ChamberError::new(ChamberFailureCode::CapabilityDenied, message)
}

#[cfg(test)]
mod tests {
    use cadenza_chamber::{
        ActivationAuthorityProofKind, ArtifactReference, CapabilityFacadeDescriptor,
        CapabilityMount, ChamberIdentity, ExecutionEvidencePolicy, MaterializationPlan,
        RuntimeComponentDigests, RuntimeRequirement, RuntimeSlice,
        RuntimeSupportManifest,
    };

    use super::*;

    #[test]
    fn provider_injects_custodied_owner_and_canonical_plan() {
        let image = image();
        let mut provider = ReconciliationControlProvider::new(
            FakeAuthority::returning(json!({"status": "committed"})),
            image.clone(),
        )
        .unwrap();
        let invocation = invocation(
            &image,
            "commit_plan",
            json!({"lease_epoch": 7, "plan": {"b": 2, "a": 1}}),
        );

        assert_eq!(provider.invoke(&invocation).unwrap()["status"], "committed");
        let request = &provider.provider.requests[0];
        assert_eq!(
            request["request_key"],
            derive_execution_key(
                "request-reconciliation",
                &json!({"idempotency_key": invocation.idempotency_key}),
            )
            .unwrap()
        );
        assert_eq!(request["idempotency_key"], "idempotency.reconciliation.1");
        assert_eq!(request["payload"]["owner_cell_key"], image.chamber.cell_key);
        assert_eq!(
            request["payload"]["owner_cell_generation_key"],
            image.chamber.cell_generation_key
        );
        assert_eq!(
            request["payload"]["canonical_base64"],
            base64::engine::general_purpose::STANDARD.encode(br#"{"a":1,"b":2}"#)
        );
    }

    #[test]
    fn provider_request_identity_survives_adapter_sequence_restart() {
        let image = image();
        let mut provider = ReconciliationControlProvider::new(
            FakeAuthority::returning(json!({"status": "ok"})),
            image.clone(),
        )
        .unwrap();
        let first = invocation_with_idempotency(
            &image,
            "read_work",
            json!({"lease_epoch": 7}),
            "idempotency.reconciliation.placement-a",
        );
        let second = invocation_with_idempotency(
            &image,
            "read_work",
            json!({"lease_epoch": 7}),
            "idempotency.reconciliation.placement-b",
        );

        assert_eq!(first.request_key, second.request_key);
        provider.invoke(&first).unwrap();
        provider.invoke(&second).unwrap();

        let requests = &provider.provider.requests;
        assert_ne!(requests[0]["request_key"], requests[1]["request_key"]);
        assert_eq!(
            requests[0]["idempotency_key"],
            "idempotency.reconciliation.placement-a"
        );
        assert_eq!(
            requests[1]["idempotency_key"],
            "idempotency.reconciliation.placement-b"
        );
    }

    #[test]
    fn provider_rejects_caller_authority_and_image_or_bound_drift() {
        let image = image();
        let mut provider = ReconciliationControlProvider::new(
            FakeAuthority::returning(json!({"status": "ok"})),
            image.clone(),
        )
        .unwrap();

        let hostile = invocation(
            &image,
            "read_work",
            json!({
                "lease_epoch": 7,
                "owner_cell_key": "cell.hostile"
            }),
        );
        assert_eq!(
            provider.invoke(&hostile).unwrap_err().code,
            ChamberFailureCode::AdapterProtocolInvalid
        );

        for mut drift in [
            invocation(&image, "read_work", json!({"lease_epoch": 7})),
            invocation(&image, "read_work", json!({"lease_epoch": 7})),
            invocation(&image, "read_work", json!({"lease_epoch": 7})),
        ] {
            if drift.request_key.ends_with('1') {
                drift.request_key.push('x');
            }
            drift.image_digest = digest('b');
            assert_eq!(
                provider.invoke(&drift).unwrap_err().code,
                ChamberFailureCode::CapabilityDenied
            );
        }
        let mut drift = invocation(&image, "read_work", json!({"lease_epoch": 7}));
        drift.maximum_result_bytes = 1_048_576;
        assert_eq!(
            provider.invoke(&drift).unwrap_err().code,
            ChamberFailureCode::CapabilityDenied
        );
        assert!(provider.provider.requests.is_empty());
    }

    #[test]
    fn provider_rejects_non_object_and_oversized_results() {
        let image = image();
        let invocation = invocation(
            &image,
            "renew_lease",
            json!({
                "lease_epoch": 7,
                "requested_duration_ms": 5_000
            }),
        );
        for result in [json!([]), json!({"value": "x".repeat(1_048_577)})] {
            let mut provider = ReconciliationControlProvider::new(
                FakeAuthority::returning(result),
                image.clone(),
            )
            .unwrap();
            assert_eq!(
                provider.invoke(&invocation).unwrap_err().code,
                ChamberFailureCode::AdapterProtocolInvalid
            );
        }
    }

    struct FakeAuthority {
        result: Value,
        requests: Vec<Value>,
    }

    impl FakeAuthority {
        fn returning(result: Value) -> Self {
            Self {
                result,
                requests: Vec::new(),
            }
        }
    }

    impl ReconciliationControlAuthority for FakeAuthority {
        fn invoke_control(
            &mut self,
            _operation: &str,
            request: &Value,
        ) -> Result<Value, ChamberError> {
            self.requests.push(request.clone());
            Ok(self.result.clone())
        }
    }

    fn image() -> RuntimeImageManifest {
        let digest = digest('a');
        let capability_facades = [
            ("read_work", 16_777_216),
            ("renew_lease", 1_048_576),
            ("issue_snapshot", 16_777_216),
            ("commit_plan", 1_048_576),
            ("record_action_failure", 1_048_576),
            ("close_action", 1_048_576),
        ]
        .into_iter()
        .map(
            |(operation, maximum_result_bytes)| CapabilityFacadeDescriptor {
                generated_task_key: format!(
                    "task.internal.reconciliation-{}",
                    operation.replace('_', "-")
                ),
                intent_name: operation.replace('_', "-"),
                capability_key: "reconciliation_control".to_owned(),
                mode: "use".to_owned(),
                operation: operation.to_owned(),
                maximum_result_bytes,
            },
        )
        .collect();
        RuntimeImageManifest {
            contract: "cadenza.runtime-image".to_owned(),
            version: "0".to_owned(),
            chamber: ChamberIdentity {
                chamber_key: "chamber.reconciliation-stem.1".to_owned(),
                cell_key: "cell.local.source.1".to_owned(),
                cell_generation_key: "cell-generation.local.source.0001".to_owned(),
                environment_key: "environment.local.primary".to_owned(),
                lane: ChamberLane::TrustedControl,
                image_revision: 1,
                image_epoch: 1,
                authority_revision: 1,
                projection_revision: 1,
            },
            authority_proof_kind:
                ActivationAuthorityProofKind::OperationalActivationGrant,
            authority_proof_key: "grant.reconciliation-stem.1".to_owned(),
            authority_proof_digest: digest.clone(),
            authority_evidence_chain_digest: None,
            source_authority_revision: 1,
            source_slice_key: "slice.meta.reconciliation-stem.v0".to_owned(),
            source_slice_object_key: "slice.meta.reconciliation-stem".to_owned(),
            source_slice_version_key: "version.slice.meta.reconciliation-stem.1"
                .to_owned(),
            trust_profile: "privileged".to_owned(),
            runtime: RuntimeRequirement {
                runtime_id: "cadenza.runtime.typescript".to_owned(),
                language_id: "typescript".to_owned(),
                adapter_version: "0.1.0".to_owned(),
                isolation: "chamber_process".to_owned(),
                execution_evidence_policy: ExecutionEvidencePolicy {
                    profile: "boundary".to_owned(),
                    processing_eligible: false,
                },
            },
            runtime_components: RuntimeComponentDigests {
                chamber_artifact_digest: digest.clone(),
                node_artifact_digest: digest.clone(),
                core_artifact_digest: digest.clone(),
                adapter_artifact_digest: digest.clone(),
                dependency_lock_digest: digest.clone(),
            },
            artifact: ArtifactReference {
                artifact_key: "artifact.reconciliation-stem".to_owned(),
                artifact_digest: digest.clone(),
                handler_key: "cadenza-source-slice-v0".to_owned(),
            },
            artifact_provenance_ref: "authority://reconciliation-stem".to_owned(),
            capabilities: vec![CapabilityMount {
                capability_key: "reconciliation_control".to_owned(),
                mode: "use".to_owned(),
                mount_ref: "cell-provider://reconciliation-control".to_owned(),
            }],
            runtime_support: RuntimeSupportManifest {
                implementation_digest: digest.clone(),
                support_slice_keys: Vec::new(),
                signal_forwarders: Vec::new(),
                target_proxies: Vec::new(),
                capability_facades,
            },
            generated_actor_owner_endpoints: Vec::new(),
            materialization: MaterializationPlan::SourceSlice {
                slice: RuntimeSlice {
                    slice_key: "slice.meta.reconciliation-stem.v0".to_owned(),
                    slice_version_key: "version.slice.meta.reconciliation-stem.1"
                        .to_owned(),
                    dependency_lock_digest: digest.clone(),
                    core_artifact_digest: digest.clone(),
                    tasks: Vec::new(),
                    helpers: Vec::new(),
                    globals: Vec::new(),
                    intents: Vec::new(),
                    actors: Vec::new(),
                },
            },
            image_digest: digest,
        }
    }

    fn invocation(
        image: &RuntimeImageManifest,
        operation: &str,
        payload: Value,
    ) -> CapabilityFacadeInvocation {
        invocation_with_idempotency(
            image,
            operation,
            payload,
            "idempotency.reconciliation.1",
        )
    }

    fn invocation_with_idempotency(
        image: &RuntimeImageManifest,
        operation: &str,
        payload: Value,
        idempotency_key: &str,
    ) -> CapabilityFacadeInvocation {
        let descriptor = image
            .runtime_support
            .capability_facades
            .iter()
            .find(|descriptor| descriptor.operation == operation)
            .unwrap();
        CapabilityFacadeInvocation {
            request_key: "request.reconciliation.1".to_owned(),
            idempotency_key: idempotency_key.to_owned(),
            environment_key: image.chamber.environment_key.clone(),
            cell_key: image.chamber.cell_key.clone(),
            cell_generation_key: image.chamber.cell_generation_key.clone(),
            chamber_key: image.chamber.chamber_key.clone(),
            image_digest: image.image_digest.clone(),
            image_epoch: image.chamber.image_epoch,
            source_slice_key: image.source_slice_key.clone(),
            generated_task_key: descriptor.generated_task_key.clone(),
            intent_name: descriptor.intent_name.clone(),
            capability_mount_ref: image.capabilities[0].mount_ref.clone(),
            capability_key: descriptor.capability_key.clone(),
            capability_mode: descriptor.mode.clone(),
            operation: descriptor.operation.clone(),
            initiating_subject: "subject.reconciliation-stem".to_owned(),
            runtime_principal: "principal.reconciliation-stem".to_owned(),
            trace_key: "trace.reconciliation.1".to_owned(),
            graph_execution_key: "graph-execution.reconciliation.1".to_owned(),
            deadline_unix_ms: u64::MAX,
            maximum_result_bytes: descriptor.maximum_result_bytes,
            payload,
        }
    }

    fn digest(character: char) -> String {
        format!("sha256:{}", character.to_string().repeat(64))
    }
}
