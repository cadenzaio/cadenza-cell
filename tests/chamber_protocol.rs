use std::cell::Cell;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs;
#[cfg(target_os = "linux")]
use std::io;
use std::net::TcpListener;
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
#[cfg(target_os = "linux")]
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::rc::Rc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(target_os = "linux")]
use cadenza_cell::LauncherPolicy;
use cadenza_cell::{
    build_trusted_control_plan, ArtifactIdentity, AuthorityGatewayProvider,
    BootstrapOwnerRetirementMethod, BootstrapOwnerRetirementProof,
    CellActivationCoordinator, CellIdentity, ChamberClient, ChamberEvidenceSource,
    ContainmentLimits, ContainmentPlan, ContainmentPlanRequest, Ed25519CellSigner,
    PostgresActivationReader, PostgresAuthorityBroker, PostgresRuntimeEvidencePublisher,
    RuntimeEvidencePublisher, RuntimeEvidenceReference,
};
use cadenza_chamber::{
    projection_digest, serve_cell_connection, serve_cell_connection_with_runtime_config,
    ActivationAuthority, ActivationAuthorityProof, ActivationAuthorityReader,
    ActivationEnvelope, ArtifactReference, ArtifactResolver, AuthorityAccessBroker,
    AuthorityAccessRequest, AuthorityGatewayInvocation, BootstrapHandoffProof,
    BootstrapKeyResolution, CapabilityMount, CapabilityProvider, CellGenerationIdentity,
    ChamberAuthorityProjection, ChamberError, ChamberEvidence, ChamberFailureCode,
    ChamberIdentity, ChamberLane, ContainedRuntimeConfig, ContainmentAttestation,
    ContainmentProvider, DelegationOutcomeKind, DelegationRequest, EvidenceSink,
    ResolvedArtifact, RuntimeComponentDigests, RuntimeComponentProvider,
    RuntimeSupportManifest, TrustResolver,
};
#[cfg(target_os = "linux")]
use cadenza_chamber::{
    CanonicalFrameTransport, ExecutionCustodyCommand, ExecutionCustodyMessage,
    RuntimeCustodyReceipt, EXECUTION_CUSTODY_PROTOCOL, EXECUTION_CUSTODY_VERSION,
};
use postgres::{Client, NoTls};
use serde_json::Value;
use sha2::{Digest, Sha256};

#[test]
fn cell_and_chamber_complete_handshake_status_and_stop() {
    let (cell_io, chamber_io) = UnixStream::pair().unwrap();
    let server = thread::spawn(move || serve_cell_connection(chamber_io, 1_048_576));
    let mut client = ChamberClient::new(cell_io, 1_048_576).unwrap();

    client.hello().unwrap();
    assert_eq!(client.status().unwrap(), ("created".to_owned(), None));
    client.stop().unwrap();

    server.join().unwrap().unwrap();
}

#[test]
fn preparation_callbacks_are_explicit_and_failure_is_monotonic() {
    let (cell_io, chamber_io) = UnixStream::pair().unwrap();
    let server = thread::spawn(move || serve_cell_connection(chamber_io, 1_048_576));
    let mut client = ChamberClient::new(cell_io, 1_048_576).unwrap();
    let mut host = RecordingHost::default();
    client.hello().unwrap();

    let error = client.prepare(invalid_envelope(), &mut host).unwrap_err();

    assert!(
        error.message.contains("ActivationEnvelopeInvalid"),
        "unexpected error: {}",
        error.message
    );
    assert_eq!(host.evidence.len(), 2);
    assert_eq!(client.status().unwrap(), ("failed".to_owned(), None));
    client.stop().unwrap();
    server.join().unwrap().unwrap();
}

#[test]
fn activation_and_delegation_are_rejected_before_preparation() {
    let (cell_io, chamber_io) = UnixStream::pair().unwrap();
    let server = thread::spawn(move || serve_cell_connection(chamber_io, 1_048_576));
    let mut client = ChamberClient::new(cell_io, 1_048_576).unwrap();
    let mut host = RecordingHost::default();
    let mut broker = NeverAuthorityBroker;
    client.hello().unwrap();

    let activation = client.activate(&mut host).unwrap_err();
    assert!(activation.message.contains("lifecycle_invalid"));
    let delegation = client
        .delegate(
            gateway_request(unix_time_ms() + 5_000),
            &mut host,
            &mut broker,
        )
        .unwrap_err();
    assert!(delegation.message.contains("lifecycle_invalid"));
    assert!(host.evidence.is_empty());
    client.stop().unwrap();
    server.join().unwrap().unwrap();
}

#[test]
fn signed_cell_plan_reaches_artifact_boundary_through_real_protocol() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../cadenza-chamber/contracts/fixtures/bootstrap-v0-foundation.json"
    ))
    .unwrap();
    let case = fixture["case"].clone();
    let authority = current_authority(&case);
    let chamber = chamber(&case);
    let activation_nonce = "activation.cell.conformance.0001";
    let signer =
        Ed25519CellSigner::from_seed(authority.cell_public_key_ref.clone(), [19_u8; 32]);
    let now = unix_time_ms();
    let plan = build_trusted_control_plan(ContainmentPlanRequest {
        cell: CellIdentity {
            environment_key: chamber.environment_key.clone(),
            cell_key: chamber.cell_key.clone(),
            trust_profile: "trusted_control".to_owned(),
            cell_public_key_ref: authority.cell_public_key_ref.clone(),
        },
        chamber_key: chamber.chamber_key.clone(),
        image_epoch: chamber.image_epoch,
        authority_revision: authority.authority_revision,
        activation_nonce: activation_nonce.to_owned(),
        runsc_digest: digest('1'),
        runsc_platform: "systrap".to_owned(),
        rootfs_digest: digest('2'),
        artifacts: vec![ArtifactIdentity {
            artifact_key: authority.artifact_key.clone(),
            digest: authority.artifact_digest.clone(),
        }],
        limits: ContainmentLimits {
            memory_limit_bytes: 268_435_456,
            cpu_quota_micros: 100_000,
            pids_limit: 32,
            maximum_stderr_bytes: 65_536,
            maximum_frame_bytes: 1_048_576,
        },
        issued_at_unix_ms: now.saturating_sub(1_000),
        expires_at_unix_ms: now + 60_000,
    })
    .unwrap();
    let containment = signer.attest(&plan).unwrap();
    let mut host = ConformanceHost {
        root_key: serde_json::from_value(
            fixture["conformance_key_resolutions"][0].clone(),
        )
        .unwrap(),
        cell_key: signer.public_key_resolution(),
        authority: authority.clone(),
        containment,
        evidence: vec![],
        artifact_requested: Cell::new(false),
        runtime_components: RuntimeComponentDigests {
            chamber_artifact_digest: authority.artifact_digest.clone(),
            node_artifact_digest: authority.artifact_digest.clone(),
            core_artifact_digest: authority.artifact_digest.clone(),
            adapter_artifact_digest: authority.artifact_digest.clone(),
            dependency_lock_digest: authority.artifact_digest.clone(),
        },
        resolved_artifact: None,
    };
    let envelope = ActivationEnvelope {
        chamber,
        activation_nonce: activation_nonce.to_owned(),
        authority_proof: ActivationAuthorityProof::BootstrapHandoff(
            BootstrapHandoffProof { case },
        ),
        runtime_support: empty_runtime_support(
            host.runtime_components.adapter_artifact_digest.clone(),
        ),
    };
    let (cell_io, chamber_io) = UnixStream::pair().unwrap();
    let server = thread::spawn(move || serve_cell_connection(chamber_io, 1_048_576));
    let mut client = ChamberClient::new(cell_io, 1_048_576).unwrap();

    client.hello().unwrap();
    let error = client.prepare(envelope, &mut host).unwrap_err();

    assert!(error.message.contains("ArtifactUnavailable"));
    assert!(host.artifact_requested.get());
    assert_eq!(
        host.evidence
            .iter()
            .map(|item| item.sequence)
            .collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
    assert_eq!(client.status().unwrap(), ("failed".to_owned(), None));
    client.stop().unwrap();
    server.join().unwrap().unwrap();
}

#[test]
fn real_gateway_activates_delegates_and_stops_through_the_cell_protocol() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../cadenza-chamber/contracts/fixtures/bootstrap-v0-foundation.json"
    ))
    .unwrap();
    let case = fixture["case"].clone();
    let authority = current_authority(&case);
    let chamber = chamber(&case);
    let paths = RuntimePaths::resolve();
    let runtime_components = RuntimeComponentDigests {
        chamber_artifact_digest: digest_file(
            &std::env::current_exe().expect("current test executable"),
        ),
        node_artifact_digest: digest_file(&paths.node),
        core_artifact_digest: digest_file(&paths.core_module),
        adapter_artifact_digest: digest_file(&paths.adapter_manifest),
        dependency_lock_digest: digest_file(&paths.adapter_lock),
    };
    let artifact = ResolvedArtifact {
        reference: ArtifactReference {
            artifact_key: authority.artifact_key.clone(),
            artifact_digest: authority.artifact_digest.clone(),
            handler_key: "authority-gateway-v0".to_owned(),
        },
        bytes: fs::read(&paths.gateway_artifact).unwrap(),
        provenance_ref: paths.gateway_artifact.display().to_string(),
    };
    let signer =
        Ed25519CellSigner::from_seed(authority.cell_public_key_ref.clone(), [19_u8; 32]);
    let now = unix_time_ms();
    let artifacts = vec![
        (
            authority.artifact_key.clone(),
            authority.artifact_digest.clone(),
        ),
        (
            "artifact.chamber.executable".to_owned(),
            runtime_components.chamber_artifact_digest.clone(),
        ),
        (
            "artifact.node.executable".to_owned(),
            runtime_components.node_artifact_digest.clone(),
        ),
        (
            "artifact.core.typescript".to_owned(),
            runtime_components.core_artifact_digest.clone(),
        ),
        (
            "artifact.adapter.typescript".to_owned(),
            runtime_components.adapter_artifact_digest.clone(),
        ),
        (
            "artifact.lock.typescript".to_owned(),
            runtime_components.dependency_lock_digest.clone(),
        ),
    ]
    .into_iter()
    .map(|(artifact_key, digest)| ArtifactIdentity {
        artifact_key,
        digest,
    })
    .collect();
    let plan = build_trusted_control_plan(ContainmentPlanRequest {
        cell: CellIdentity {
            environment_key: chamber.environment_key.clone(),
            cell_key: chamber.cell_key.clone(),
            trust_profile: "trusted_control".to_owned(),
            cell_public_key_ref: authority.cell_public_key_ref.clone(),
        },
        chamber_key: chamber.chamber_key.clone(),
        image_epoch: chamber.image_epoch,
        authority_revision: authority.authority_revision,
        activation_nonce: "activation.cell.runtime.0001".to_owned(),
        runsc_digest: digest('1'),
        runsc_platform: "systrap".to_owned(),
        rootfs_digest: digest('2'),
        artifacts,
        limits: ContainmentLimits {
            memory_limit_bytes: 268_435_456,
            cpu_quota_micros: 100_000,
            pids_limit: 32,
            maximum_stderr_bytes: 65_536,
            maximum_frame_bytes: 1_048_576,
        },
        issued_at_unix_ms: now.saturating_sub(1_000),
        expires_at_unix_ms: now + 60_000,
    })
    .unwrap();
    let containment = signer.attest(&plan).unwrap();
    let host = ConformanceHost {
        root_key: serde_json::from_value(
            fixture["conformance_key_resolutions"][0].clone(),
        )
        .unwrap(),
        cell_key: signer.public_key_resolution(),
        authority: authority.clone(),
        containment: containment.clone(),
        evidence: vec![],
        artifact_requested: Cell::new(false),
        runtime_components,
        resolved_artifact: Some(artifact.clone()),
    };
    let envelope = ActivationEnvelope {
        chamber,
        activation_nonce: "activation.cell.runtime.0001".to_owned(),
        authority_proof: ActivationAuthorityProof::BootstrapHandoff(
            BootstrapHandoffProof { case },
        ),
        runtime_support: empty_runtime_support(
            host.runtime_components.adapter_artifact_digest.clone(),
        ),
    };
    let runtime_config = ContainedRuntimeConfig {
        node_executable: paths.node,
        dependency_lock: paths.adapter_lock,
        adapter_manifest: paths.adapter_manifest,
        adapter_module: paths.adapter_module,
        core_module: paths.core_module,
        maximum_stderr_bytes: 65_536,
        request_timeout: Duration::from_secs(5),
    };
    let (cell_io, chamber_io) = UnixStream::pair().unwrap();
    let server = thread::spawn(move || {
        serve_cell_connection_with_runtime_config(chamber_io, 1_048_576, runtime_config)
    });
    let client = ChamberClient::new(cell_io, 1_048_576).unwrap();
    let provider_calls = Rc::new(RefCell::new(Vec::new()));
    let provider = RecordingProvider {
        calls: Rc::clone(&provider_calls),
    };
    let reader = StaticAuthorityReader {
        authority: authority.clone(),
    };
    let mut coordinator = CellActivationCoordinator::new(client, host, reader, provider);

    let image = coordinator
        .activate(envelope, &artifact, &authority.slice_key)
        .unwrap()
        .clone();
    let proofs = coordinator
        .activation_proofs(&containment, "actor.runtime")
        .unwrap();
    assert_eq!(
        proofs.containment.expected_authority_revision,
        authority.authority_revision
    );
    assert_eq!(proofs.materialization.image_digest, image.image_digest);
    assert_eq!(proofs.readiness.evidence_type.as_str(), "readiness");
    let mut projection = ChamberAuthorityProjection {
        cell_generation: CellGenerationIdentity {
            environment_key: image.chamber.environment_key.clone(),
            cell_key: image.chamber.cell_key.clone(),
            cell_generation_key: image.chamber.cell_generation_key.clone(),
        },
        self_chamber_key: image.chamber.chamber_key.clone(),
        self_image_epoch: image.chamber.image_epoch,
        projection_revision: 1,
        source_host_meta_authority_revision: 4,
        support_slice_keys: vec![],
        routes_by_signal: BTreeMap::new(),
        routes_by_target: BTreeMap::new(),
        projection_digest: String::new(),
    };
    projection.projection_digest = projection_digest(&projection).unwrap();
    let acknowledgement = coordinator.apply_projection(projection.clone()).unwrap();
    assert_eq!(
        acknowledgement.projection_digest,
        projection.projection_digest
    );
    assert_eq!(acknowledgement.projection_revision, 1);
    let invalid_retirement = BootstrapOwnerRetirementProof {
        deployment_proof_ref: "proofref://test/incomplete-retirement".to_owned(),
        bootstrap_principal_key: "bootstrap.owner".to_owned(),
        method: BootstrapOwnerRetirementMethod::LoginDisabled,
        active_sessions_remaining: 1,
        authentication_attempted: true,
        authentication_rejected: true,
        normalized_rejection: "bootstrap_principal_authentication_rejected".to_owned(),
        verified_at_unix_ms: unix_time_ms(),
    };
    assert_eq!(
        invalid_retirement
            .into_runtime_evidence(&image, "actor.runtime")
            .unwrap_err()
            .code,
        ChamberFailureCode::EvidenceRejected
    );
    let outcome = coordinator
        .delegate(gateway_request(unix_time_ms() + 5_000))
        .unwrap();

    assert_eq!(outcome.outcome, DelegationOutcomeKind::Fulfilled);
    assert!(outcome.execution_started);
    let provider_calls = provider_calls.borrow();
    assert_eq!(provider_calls.len(), 1);
    assert_eq!(
        provider_calls[0].operation,
        "Tag.RecomputeEffectiveForObject"
    );
    assert_eq!(
        provider_calls[0].authority_revision,
        authority.authority_revision
    );
    drop(provider_calls);
    assert_eq!(
        coordinator.image().unwrap().image_digest,
        image.image_digest
    );
    coordinator.stop().unwrap();
    server.join().unwrap().unwrap();
    let host = coordinator.host();
    assert_eq!(
        host.evidence
            .iter()
            .map(|item| item.sequence)
            .collect::<Vec<_>>(),
        (1..=host.evidence.len() as u64).collect::<Vec<_>>()
    );
}

#[test]
#[ignore = "requires local PostgreSQL and Node runtimes"]
fn cell_drives_the_real_atomic_operational_transition() {
    let cluster = PostgresTestCluster::start();
    cluster.bootstrap_external();
    let fixture: Value = serde_json::from_str(include_str!(
        "../../cadenza-chamber/contracts/fixtures/bootstrap-v0-foundation.json"
    ))
    .unwrap();
    let case = fixture["case"].clone();
    let authority = current_authority(&case);
    let chamber = chamber(&case);
    let handoff_key = text(&case, &["handoff", "handoff_key"]);
    let trust_root_version = authority.trust_root_version;
    let contained_runtime = ContainedProofRuntime::from_environment();
    let paths = contained_runtime
        .as_ref()
        .map_or_else(RuntimePaths::resolve, ContainedProofRuntime::runtime_paths);
    let chamber_executable = contained_runtime.as_ref().map_or_else(
        || std::env::current_exe().expect("current test executable"),
        ContainedProofRuntime::chamber_executable,
    );
    let runtime_components = RuntimeComponentDigests {
        chamber_artifact_digest: digest_file(&chamber_executable),
        node_artifact_digest: digest_file(&paths.node),
        core_artifact_digest: digest_file(&paths.core_module),
        adapter_artifact_digest: digest_file(&paths.adapter_manifest),
        dependency_lock_digest: digest_file(&paths.adapter_lock),
    };
    let artifact = ResolvedArtifact {
        reference: ArtifactReference {
            artifact_key: authority.artifact_key.clone(),
            artifact_digest: authority.artifact_digest.clone(),
            handler_key: "authority-gateway-v0".to_owned(),
        },
        bytes: fs::read(&paths.gateway_artifact).unwrap(),
        provenance_ref: paths.gateway_artifact.display().to_string(),
    };
    let signer =
        Ed25519CellSigner::from_seed(authority.cell_public_key_ref.clone(), [19_u8; 32]);
    let now = unix_time_ms();
    let artifacts = vec![
        (
            authority.artifact_key.clone(),
            authority.artifact_digest.clone(),
        ),
        (
            "artifact.chamber.executable".to_owned(),
            runtime_components.chamber_artifact_digest.clone(),
        ),
        (
            "artifact.node.executable".to_owned(),
            runtime_components.node_artifact_digest.clone(),
        ),
        (
            "artifact.core.typescript".to_owned(),
            runtime_components.core_artifact_digest.clone(),
        ),
        (
            "artifact.adapter.typescript".to_owned(),
            runtime_components.adapter_artifact_digest.clone(),
        ),
        (
            "artifact.lock.typescript".to_owned(),
            runtime_components.dependency_lock_digest.clone(),
        ),
    ]
    .into_iter()
    .map(|(artifact_key, digest)| ArtifactIdentity {
        artifact_key,
        digest,
    })
    .collect();
    let activation_nonce = "activation.cell.postgres.0001";
    let (runsc_digest, rootfs_digest) = contained_runtime.as_ref().map_or_else(
        || (digest('1'), digest('2')),
        ContainedProofRuntime::measurements,
    );
    let plan = build_trusted_control_plan(ContainmentPlanRequest {
        cell: CellIdentity {
            environment_key: chamber.environment_key.clone(),
            cell_key: chamber.cell_key.clone(),
            trust_profile: "trusted_control".to_owned(),
            cell_public_key_ref: authority.cell_public_key_ref.clone(),
        },
        chamber_key: chamber.chamber_key.clone(),
        image_epoch: chamber.image_epoch,
        authority_revision: authority.authority_revision,
        activation_nonce: activation_nonce.to_owned(),
        runsc_digest,
        runsc_platform: "systrap".to_owned(),
        rootfs_digest,
        artifacts,
        limits: ContainmentLimits {
            memory_limit_bytes: 268_435_456,
            cpu_quota_micros: 100_000,
            pids_limit: 128,
            maximum_stderr_bytes: 65_536,
            maximum_frame_bytes: 1_048_576,
        },
        issued_at_unix_ms: now.saturating_sub(1_000),
        expires_at_unix_ms: now + 120_000,
    })
    .unwrap();
    let containment = signer.attest(&plan).unwrap();
    let host = ConformanceHost {
        root_key: serde_json::from_value(
            fixture["conformance_key_resolutions"][0].clone(),
        )
        .unwrap(),
        cell_key: signer.public_key_resolution(),
        authority: authority.clone(),
        containment: containment.clone(),
        evidence: vec![],
        artifact_requested: Cell::new(false),
        runtime_components,
        resolved_artifact: Some(artifact.clone()),
    };
    let envelope = ActivationEnvelope {
        chamber,
        activation_nonce: activation_nonce.to_owned(),
        authority_proof: ActivationAuthorityProof::BootstrapHandoff(
            BootstrapHandoffProof { case },
        ),
        runtime_support: empty_runtime_support(
            host.runtime_components.adapter_artifact_digest.clone(),
        ),
    };
    let runtime_config = ContainedRuntimeConfig {
        node_executable: paths.node,
        dependency_lock: paths.adapter_lock,
        adapter_manifest: paths.adapter_manifest,
        adapter_module: paths.adapter_module,
        core_module: paths.core_module,
        maximum_stderr_bytes: 65_536,
        request_timeout: Duration::from_secs(10),
    };
    let (cell_io, chamber_io) = UnixStream::pair().unwrap();
    let server = ChamberServer::start(
        chamber_io,
        runtime_config,
        contained_runtime.as_ref(),
        &plan,
    );
    let reader = PostgresActivationReader::connect(
        &cluster.parameters("cadenza_test_activation"),
        authority.cell_key.clone(),
    )
    .unwrap();
    let broker =
        PostgresAuthorityBroker::connect(&cluster.parameters("cadenza_test_gateway"))
            .unwrap();
    let publisher = PostgresRuntimeEvidencePublisher::connect(
        &cluster.parameters("cadenza_test_gateway"),
    )
    .unwrap();
    let client = ChamberClient::new(cell_io, 1_048_576).unwrap();
    let mut coordinator = CellActivationCoordinator::new(client, host, reader, broker);
    let image = coordinator
        .activate(envelope, &artifact, &authority.slice_key)
        .unwrap()
        .clone();
    server.verify_limits(&plan);
    let activation_references = coordinator
        .activation_proofs(&containment, "actor.runtime")
        .unwrap()
        .publish(&publisher)
        .unwrap();

    cluster.retire_bootstrap_owner();
    let retirement = BootstrapOwnerRetirementProof {
        deployment_proof_ref: "proofref://test/bootstrap-owner-retirement".to_owned(),
        bootstrap_principal_key: "cadenza_test_bootstrap_owner".to_owned(),
        method: BootstrapOwnerRetirementMethod::LoginDisabled,
        active_sessions_remaining: 0,
        authentication_attempted: true,
        authentication_rejected: true,
        normalized_rejection: "bootstrap_principal_authentication_rejected".to_owned(),
        verified_at_unix_ms: unix_time_ms(),
    }
    .into_runtime_evidence(&image, "actor.runtime")
    .unwrap();
    let retirement_receipt = publisher.append_runtime_evidence(&retirement).unwrap();
    let retirement_reference = RuntimeEvidenceReference {
        evidence_key: retirement_receipt.evidence_key,
        evidence_digest: retirement_receipt.evidence_digest,
    };
    let payload = activation_references
        .operational_transition_payload(
            &image,
            &handoff_key,
            trust_root_version,
            &retirement_reference,
        )
        .unwrap();
    let request = DelegationRequest {
        ingress_key: "request.environment.operational.0001".to_owned(),
        task_key: "task.authority.environment.request-operational-transition".to_owned(),
        context: payload,
        initiating_subject: "actor.gateway".to_owned(),
        runtime_principal: "actor.runtime".to_owned(),
        trace_key: "trace.10000000-0000-4000-8000-000000000001".to_owned(),
        creates_trace: true,
        source_graph_execution_key: None,
        source_effect_key: None,
        source_inquiry_key: None,
        distribution_execution_key: None,
        transport_attempt_key: None,
        idempotency_key: "idempotency.environment.operational.0001".to_owned(),
        deadline_unix_ms: unix_time_ms() + 30_000,
        maximum_result_bytes: 65_536,
    };
    let outcome = coordinator.delegate(request.clone()).unwrap();
    assert_eq!(outcome.outcome, DelegationOutcomeKind::Fulfilled);
    let gateway_result = outcome.result.as_ref().unwrap();
    assert_eq!(gateway_result["result"]["outcome"], "operational");
    assert!(
        gateway_result["result"]["gateway_self_test_evidence"]["evidence_key"]
            .as_str()
            .unwrap()
            .contains("gateway-self-test")
    );

    let replay = coordinator.delegate(request).unwrap();
    let replay_gateway = replay.result.as_ref().unwrap();
    for field in [
        "contract",
        "version",
        "request_key",
        "idempotency_key",
        "operation",
        "outcome",
        "authority_revision_before",
        "authority_revision_after",
        "evidence_key",
        "result",
    ] {
        assert_eq!(replay_gateway[field], gateway_result[field]);
    }
    let state = cluster.operational_state();
    assert_eq!(
        state,
        ("handoff_ready".to_owned(), "operational".to_owned(), 2)
    );
    coordinator.stop().unwrap();
    server.finish();
}

fn invalid_envelope() -> ActivationEnvelope {
    ActivationEnvelope {
        chamber: ChamberIdentity {
            chamber_key: "chamber.test.invalid.0001".to_owned(),
            cell_key: "cell.test.control.1".to_owned(),
            cell_generation_key: "cell-generation.test.control.0001".to_owned(),
            environment_key: "environment.test".to_owned(),
            lane: ChamberLane::TrustedControl,
            image_revision: 1,
            image_epoch: 1,
            authority_revision: 1,
            projection_revision: 1,
        },
        activation_nonce: "activation.test.invalid.0001".to_owned(),
        authority_proof: ActivationAuthorityProof::BootstrapHandoff(
            BootstrapHandoffProof {
                case: serde_json::json!({}),
            },
        ),
        runtime_support: empty_runtime_support(format!("sha256:{}", "0".repeat(64))),
    }
}

fn empty_runtime_support(implementation_digest: String) -> RuntimeSupportManifest {
    RuntimeSupportManifest {
        implementation_digest,
        support_slice_keys: vec![],
        signal_forwarders: vec![],
        target_proxies: vec![],
        capability_facades: vec![],
    }
}

#[derive(Default)]
struct RecordingHost {
    evidence: Vec<ChamberEvidence>,
}

impl EvidenceSink for RecordingHost {
    fn append_evidence(&mut self, evidence: ChamberEvidence) -> Result<(), ChamberError> {
        self.evidence.push(evidence);
        Ok(())
    }
}

impl TrustResolver for RecordingHost {
    fn resolve_public_key(
        &self,
        _: &str,
    ) -> Result<BootstrapKeyResolution, ChamberError> {
        unreachable!("invalid candidate must fail before key resolution")
    }
}

impl ActivationAuthorityReader for RecordingHost {
    fn read_activation_authority(
        &self,
        _: &str,
        _: &str,
    ) -> Result<ActivationAuthority, ChamberError> {
        unreachable!("invalid candidate must fail before authority resolution")
    }
}

impl ContainmentProvider for RecordingHost {
    fn containment_attestation(&self) -> Result<ContainmentAttestation, ChamberError> {
        unreachable!("invalid candidate must fail before containment resolution")
    }
}

impl CapabilityProvider for RecordingHost {
    fn capability_mounts(&self) -> Result<Vec<CapabilityMount>, ChamberError> {
        unreachable!("invalid candidate must fail before capability resolution")
    }
}

impl RuntimeComponentProvider for RecordingHost {
    fn runtime_component_digests(&self) -> Result<RuntimeComponentDigests, ChamberError> {
        unreachable!("invalid candidate must fail before runtime component resolution")
    }
}

impl ArtifactResolver for RecordingHost {
    fn resolve_artifact(
        &self,
        _: &ArtifactReference,
    ) -> Result<ResolvedArtifact, ChamberError> {
        unreachable!("invalid candidate must fail before artifact resolution")
    }
}

struct ConformanceHost {
    root_key: BootstrapKeyResolution,
    cell_key: BootstrapKeyResolution,
    authority: ActivationAuthority,
    containment: ContainmentAttestation,
    evidence: Vec<ChamberEvidence>,
    artifact_requested: Cell<bool>,
    runtime_components: RuntimeComponentDigests,
    resolved_artifact: Option<ResolvedArtifact>,
}

impl TrustResolver for ConformanceHost {
    fn resolve_public_key(
        &self,
        public_key_ref: &str,
    ) -> Result<BootstrapKeyResolution, ChamberError> {
        match public_key_ref {
            reference if reference == self.root_key.public_key_ref => {
                Ok(self.root_key.clone())
            }
            reference if reference == self.cell_key.public_key_ref => {
                Ok(self.cell_key.clone())
            }
            _ => Err(ChamberError::new(
                ChamberFailureCode::TrustMismatch,
                "public key is not enrolled",
            )),
        }
    }
}

impl ActivationAuthorityReader for ConformanceHost {
    fn read_activation_authority(
        &self,
        _: &str,
        _: &str,
    ) -> Result<ActivationAuthority, ChamberError> {
        Ok(self.authority.clone())
    }
}

impl ContainmentProvider for ConformanceHost {
    fn containment_attestation(&self) -> Result<ContainmentAttestation, ChamberError> {
        Ok(self.containment.clone())
    }
}

impl CapabilityProvider for ConformanceHost {
    fn capability_mounts(&self) -> Result<Vec<CapabilityMount>, ChamberError> {
        Ok(vec![CapabilityMount {
            capability_key: "authority_access".to_owned(),
            mode: "admin".to_owned(),
            mount_ref: "mount://authority/admin".to_owned(),
        }])
    }
}

impl RuntimeComponentProvider for ConformanceHost {
    fn runtime_component_digests(&self) -> Result<RuntimeComponentDigests, ChamberError> {
        Ok(self.runtime_components.clone())
    }
}

impl ArtifactResolver for ConformanceHost {
    fn resolve_artifact(
        &self,
        _: &ArtifactReference,
    ) -> Result<ResolvedArtifact, ChamberError> {
        self.artifact_requested.set(true);
        self.resolved_artifact.clone().ok_or_else(|| {
            ChamberError::new(
                ChamberFailureCode::ArtifactUnavailable,
                "fixture artifact is intentionally unavailable",
            )
        })
    }
}

impl EvidenceSink for ConformanceHost {
    fn append_evidence(&mut self, evidence: ChamberEvidence) -> Result<(), ChamberError> {
        self.evidence.push(evidence);
        Ok(())
    }
}

impl ChamberEvidenceSource for ConformanceHost {
    fn chamber_evidence(&self) -> &[ChamberEvidence] {
        &self.evidence
    }
}

fn current_authority(case: &Value) -> ActivationAuthority {
    let handoff = &case["handoff"];
    ActivationAuthority {
        environment_key: text(handoff, &["environment_key"]),
        authority_revision: handoff["authority_revision"].as_u64().unwrap(),
        trust_root_key_id: text(handoff, &["trust_root", "root_key_id"]),
        trust_root_version: handoff["trust_root"]["trust_root_version"]
            .as_u64()
            .unwrap(),
        trust_root_public_key_ref: text(case, &["trust_root", "root_public_key_ref"]),
        trust_root_status: "active".to_owned(),
        cell_key: text(handoff, &["first_cell", "cell_key"]),
        cell_public_key_ref: text(handoff, &["first_cell", "cell_public_key_ref"]),
        cell_trust_profile: text(handoff, &["first_cell", "trust_profile"]),
        cell_status: "active".to_owned(),
        slice_key: text(handoff, &["authority_slice", "slice_key"]),
        slice_trust_profile: text(case, &["authority_slice", "trust_profile"]),
        slice_version_key: text(handoff, &["authority_slice", "version_key"]),
        slice_status: "active".to_owned(),
        artifact_key: text(handoff, &["authority_slice", "artifact_key"]),
        artifact_digest: text(handoff, &["authority_slice", "artifact_digest"]),
        runtime_id: text(handoff, &["runtime_requirement", "runtime_id"]),
        adapter_version: text(handoff, &["runtime_requirement", "adapter_version"]),
        activation_policy_ref: text(handoff, &["activation_policy_ref"]),
        activation_allowed: true,
        artifact_revoked: false,
        activation_assignment: None,
    }
}

fn chamber(case: &Value) -> ChamberIdentity {
    ChamberIdentity {
        chamber_key: "chamber.local.control.0001".to_owned(),
        cell_key: text(case, &["handoff", "first_cell", "cell_key"]),
        cell_generation_key: "cell-generation.local.control.0001".to_owned(),
        environment_key: text(case, &["handoff", "environment_key"]),
        lane: ChamberLane::TrustedControl,
        image_revision: 1,
        image_epoch: 1,
        authority_revision: case["handoff"]["authority_revision"].as_u64().unwrap(),
        projection_revision: 1,
    }
}

fn text(value: &Value, path: &[&str]) -> String {
    path.iter()
        .fold(value, |current, segment| &current[*segment])
        .as_str()
        .unwrap()
        .to_owned()
}

fn digest(character: char) -> String {
    format!("sha256:{}", character.to_string().repeat(64))
}

fn unix_time_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

struct StaticAuthorityReader {
    authority: ActivationAuthority,
}

struct NeverAuthorityBroker;

impl AuthorityAccessBroker for NeverAuthorityBroker {
    fn invoke(&mut self, _: &AuthorityAccessRequest) -> Result<Value, ChamberError> {
        panic!("authority broker must not be reached before preparation")
    }
}

impl ActivationAuthorityReader for StaticAuthorityReader {
    fn read_activation_authority(
        &self,
        _: &str,
        _: &str,
    ) -> Result<ActivationAuthority, ChamberError> {
        Ok(self.authority.clone())
    }
}

struct RecordingProvider {
    calls: Rc<RefCell<Vec<AuthorityGatewayInvocation>>>,
}

impl AuthorityGatewayProvider for RecordingProvider {
    fn invoke_gateway(
        &mut self,
        invocation: &AuthorityGatewayInvocation,
    ) -> Result<Value, ChamberError> {
        self.calls.borrow_mut().push(invocation.clone());
        Ok(serde_json::json!({
            "contract": "cadenza.authority-gateway-result",
            "version": "0.1.0",
            "request_key": invocation.request_key,
            "idempotency_key": invocation.idempotency_key,
            "operation": invocation.operation,
            "execution_started": true,
            "outcome": "committed",
            "authority_revision_before": invocation.authority_revision,
            "authority_revision_after": invocation.authority_revision + 1,
            "result": { "object_key": invocation.payload["object_key"] },
            "evidence_key": "evidence.gateway.protocol.0001"
        }))
    }
}

fn gateway_request(deadline_unix_ms: u64) -> DelegationRequest {
    DelegationRequest {
        ingress_key: "request.gateway.protocol.0001".to_owned(),
        task_key: "task.authority.tag.recompute-effective-for-object".to_owned(),
        context: serde_json::json!({
            "caller_object_key": "actor.gateway",
            "object_key": "object.target"
        }),
        initiating_subject: "actor.gateway".to_owned(),
        runtime_principal: "actor.runtime".to_owned(),
        trace_key: "trace.10000000-0000-4000-8000-000000000001".to_owned(),
        creates_trace: true,
        source_graph_execution_key: None,
        source_effect_key: None,
        source_inquiry_key: None,
        distribution_execution_key: None,
        transport_attempt_key: None,
        idempotency_key: "idempotency.gateway.protocol.0001".to_owned(),
        deadline_unix_ms,
        maximum_result_bytes: 65_536,
    }
}

enum ChamberServer {
    Local(thread::JoinHandle<Result<(), ChamberError>>),
    #[cfg(target_os = "linux")]
    Gvisor {
        child: Child,
        bundle_directory: PathBuf,
        custody_server: thread::JoinHandle<()>,
    },
}

impl ChamberServer {
    fn start(
        chamber_io: UnixStream,
        runtime_config: ContainedRuntimeConfig,
        contained_runtime: Option<&ContainedProofRuntime>,
        plan: &ContainmentPlan,
    ) -> Self {
        #[cfg(target_os = "linux")]
        if let Some(runtime) = contained_runtime {
            return runtime.launch(chamber_io, plan);
        }
        let _ = contained_runtime;
        let _ = plan;
        Self::Local(thread::spawn(move || {
            serve_cell_connection_with_runtime_config(
                chamber_io,
                1_048_576,
                runtime_config,
            )
        }))
    }

    fn verify_limits(&self, plan: &ContainmentPlan) {
        #[cfg(target_os = "linux")]
        if matches!(self, Self::Gvisor { .. }) {
            let cgroup = find_cgroup(Path::new("/sys/fs/cgroup"), &plan.bundle_id, 0)
                .unwrap_or_else(|| {
                    panic!("cgroup for {} was not created", plan.bundle_id)
                });
            assert_eq!(
                fs::read_to_string(cgroup.join("memory.max"))
                    .unwrap()
                    .trim(),
                plan.measurement.memory_limit_bytes.to_string()
            );
            assert_eq!(
                fs::read_to_string(cgroup.join("pids.max")).unwrap().trim(),
                plan.measurement.pids_limit.to_string()
            );
            assert_eq!(
                fs::read_to_string(cgroup.join("cpu.max")).unwrap().trim(),
                format!("{} 100000", plan.measurement.cpu_quota_micros)
            );
        }
        let _ = plan;
    }

    fn finish(self) {
        match self {
            Self::Local(server) => server.join().unwrap().unwrap(),
            #[cfg(target_os = "linux")]
            Self::Gvisor {
                mut child,
                bundle_directory,
                custody_server,
            } => {
                let status = child.wait().unwrap();
                assert!(status.success(), "runsc exited with {status}");
                fs::remove_dir_all(bundle_directory).unwrap();
                custody_server.join().unwrap();
            }
        }
    }
}

#[cfg(target_os = "linux")]
struct ContainedProofRuntime {
    rootfs_staging: PathBuf,
    runsc_digest: String,
}

#[cfg(target_os = "linux")]
impl ContainedProofRuntime {
    fn from_environment() -> Option<Self> {
        let rootfs_staging = std::env::var_os("CADENZA_GVISOR_ROOTFS_STAGING")?;
        let runsc_digest = std::env::var("CADENZA_RUNSC_DIGEST")
            .expect("CADENZA_RUNSC_DIGEST is required with the gVisor rootfs");
        Some(Self {
            rootfs_staging: PathBuf::from(rootfs_staging),
            runsc_digest,
        })
    }

    fn runtime_paths(&self) -> RuntimePaths {
        RuntimePaths::resolve_in_rootfs(&self.rootfs_staging)
    }

    fn chamber_executable(&self) -> PathBuf {
        fs::canonicalize(self.rootfs_staging.join("opt/cadenza/bin/cadenza-chamber"))
            .unwrap()
    }

    fn measurements(&self) -> (String, String) {
        (
            self.runsc_digest.clone(),
            LauncherPolicy::digest_rootfs(&self.rootfs_staging).unwrap(),
        )
    }

    fn launch(&self, chamber_io: UnixStream, plan: &ContainmentPlan) -> ChamberServer {
        assert_eq!(
            unsafe { libc::geteuid() },
            0,
            "gVisor proof must run as root"
        );
        let rootfs = Path::new("/var/lib/cadenza/rootfs").join(format!(
            "sha256-{}",
            plan.measurement
                .rootfs_digest
                .strip_prefix("sha256:")
                .unwrap()
        ));
        if rootfs.exists() {
            fs::remove_dir_all(&rootfs).unwrap();
        }
        fs::create_dir_all(rootfs.parent().unwrap()).unwrap();
        fs::rename(&self.rootfs_staging, &rootfs).unwrap();

        let invocation = LauncherPolicy::prepare_verified(plan).unwrap();
        if invocation.bundle_directory.exists() {
            fs::remove_dir_all(&invocation.bundle_directory).unwrap();
        }
        fs::create_dir_all(&invocation.bundle_directory).unwrap();
        fs::write(
            invocation.bundle_directory.join("config.json"),
            serde_json::to_vec(&plan.oci).unwrap(),
        )
        .unwrap();

        let (custody_cell_io, custody_chamber_io) = UnixStream::pair().unwrap();
        let maximum_frame_bytes =
            usize::try_from(plan.measurement.maximum_frame_bytes).unwrap();
        let custody_server = thread::spawn(move || {
            let mut transport =
                CanonicalFrameTransport::new(custody_cell_io, maximum_frame_bytes)
                    .unwrap();
            while let Ok(command) = transport.receive::<ExecutionCustodyCommand>() {
                let ExecutionCustodyCommand::Capture {
                    protocol,
                    version,
                    request_id,
                    capture,
                } = command;
                assert_eq!(protocol, EXECUTION_CUSTODY_PROTOCOL);
                assert_eq!(version, EXECUTION_CUSTODY_VERSION);
                capture.validate().unwrap();
                let receipt = RuntimeCustodyReceipt {
                    contract: "cadenza.runtime-execution-custody-receipt".to_owned(),
                    version: "0".to_owned(),
                    through_report_sequence: capture.report_sequence,
                    receipt_key: format!(
                        "runtime-custody-receipt.10000000-0000-4000-8000-{:012x}",
                        capture.report_sequence
                    ),
                    accepted_at_unix_ms: unix_time_ms(),
                    custody: "cell_durable".to_owned(),
                    receipt_digest: None,
                };
                receipt.validate().unwrap();
                if transport
                    .send(&ExecutionCustodyMessage::Receipt {
                        protocol: EXECUTION_CUSTODY_PROTOCOL.to_owned(),
                        version: EXECUTION_CUSTODY_VERSION.to_owned(),
                        request_id,
                        receipt,
                    })
                    .is_err()
                {
                    break;
                }
            }
        });
        let source_fd = chamber_io.as_raw_fd();
        let custody_source_fd = custody_chamber_io.as_raw_fd();
        let mut command = Command::new(&invocation.executable);
        command.args(&invocation.arguments);
        unsafe {
            command.pre_exec(move || {
                if libc::dup2(source_fd, 3) < 0
                    || libc::fcntl(3, libc::F_SETFD, 0) < 0
                    || libc::dup2(custody_source_fd, 4) < 0
                    || libc::fcntl(4, libc::F_SETFD, 0) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = command.spawn().unwrap();
        drop(chamber_io);
        drop(custody_chamber_io);
        ChamberServer::Gvisor {
            child,
            bundle_directory: invocation.bundle_directory,
            custody_server,
        }
    }
}

#[cfg(not(target_os = "linux"))]
struct ContainedProofRuntime;

#[cfg(not(target_os = "linux"))]
impl ContainedProofRuntime {
    fn from_environment() -> Option<Self> {
        None
    }

    fn runtime_paths(&self) -> RuntimePaths {
        unreachable!("contained proof runtime is Linux-only")
    }

    fn chamber_executable(&self) -> PathBuf {
        unreachable!("contained proof runtime is Linux-only")
    }

    fn measurements(&self) -> (String, String) {
        unreachable!("contained proof runtime is Linux-only")
    }
}

#[cfg(target_os = "linux")]
fn find_cgroup(root: &Path, bundle_id: &str, depth: usize) -> Option<PathBuf> {
    if depth > 4 {
        return None;
    }
    for entry in fs::read_dir(root).ok()?.filter_map(Result::ok) {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        if entry.file_name().to_string_lossy().contains(bundle_id) {
            return Some(path);
        }
        if let Some(found) = find_cgroup(&path, bundle_id, depth + 1) {
            return Some(found);
        }
    }
    None
}

struct RuntimePaths {
    node: PathBuf,
    gateway_artifact: PathBuf,
    adapter_manifest: PathBuf,
    adapter_module: PathBuf,
    adapter_lock: PathBuf,
    core_module: PathBuf,
}

impl RuntimePaths {
    fn resolve() -> Self {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR"));
        let workspace = repo.parent().unwrap();
        Self {
            node: fs::canonicalize(which_node()).unwrap(),
            gateway_artifact: fs::canonicalize(
                workspace
                    .join("cadenza-environment/packages/authority-gateway/artifact/authority-gateway-v0.json"),
            )
            .unwrap(),
            adapter_manifest: fs::canonicalize(workspace.join(
                "cadenza-chamber/adapters/typescript/artifact/adapter-artifact.json",
            ))
            .unwrap(),
            adapter_module: fs::canonicalize(
                workspace
                    .join("cadenza-chamber/adapters/typescript/artifact/dist/main.js"),
            )
            .unwrap(),
            adapter_lock: fs::canonicalize(
                workspace.join("cadenza-chamber/adapters/typescript/package-lock.json"),
            )
            .unwrap(),
            core_module: fs::canonicalize(workspace.join("cadenza/dist/index.mjs"))
                .unwrap(),
        }
    }

    #[cfg(target_os = "linux")]
    fn resolve_in_rootfs(rootfs: &Path) -> Self {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR"));
        let workspace = repo.parent().unwrap();
        Self {
            node: fs::canonicalize(rootfs.join("opt/cadenza/bin/node")).unwrap(),
            gateway_artifact: fs::canonicalize(
                workspace
                    .join("cadenza-environment/packages/authority-gateway/artifact/authority-gateway-v0.json"),
            )
            .unwrap(),
            adapter_manifest: fs::canonicalize(
                rootfs.join(
                    "opt/cadenza/adapters/typescript/artifact/adapter-artifact.json",
                ),
            )
            .unwrap(),
            adapter_module: fs::canonicalize(
                rootfs.join("opt/cadenza/adapters/typescript/artifact/dist/main.js"),
            )
            .unwrap(),
            adapter_lock: fs::canonicalize(
                rootfs.join("opt/cadenza/adapters/typescript/package-lock.json"),
            )
            .unwrap(),
            core_module: fs::canonicalize(rootfs.join("opt/cadenza/core/index.mjs"))
                .unwrap(),
        }
    }
}

fn which_node() -> PathBuf {
    let output = std::process::Command::new("which")
        .arg("node")
        .output()
        .unwrap();
    assert!(output.status.success());
    PathBuf::from(String::from_utf8(output.stdout).unwrap().trim())
}

fn digest_file(path: &Path) -> String {
    format!(
        "sha256:{}",
        hex::encode(Sha256::digest(fs::read(path).unwrap()))
    )
}

struct PostgresTestCluster {
    child: Child,
    directory: PathBuf,
    port: u16,
}

impl PostgresTestCluster {
    fn start() -> Self {
        let directory = std::env::temp_dir().join(format!(
            "cadenza-cell-postgres-{}-{}",
            std::process::id(),
            unix_time_ms()
        ));
        let data = directory.join("data");
        fs::create_dir_all(&directory).unwrap();
        prepare_postgres_directory(&directory);
        let initialized = postgres_command("initdb")
            .args([
                "-D",
                data.to_str().unwrap(),
                "-A",
                "trust",
                "-U",
                "postgres",
            ])
            .args(["--no-locale", "--encoding=UTF8"])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .expect("initdb is required for PostgreSQL integration");
        assert!(
            initialized.status.success(),
            "initdb failed: {}",
            String::from_utf8_lossy(&initialized.stderr)
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let child = postgres_command("postgres")
            .args(["-D", data.to_str().unwrap(), "-h", "127.0.0.1"])
            .args(["-p", &port.to_string(), "-F"])
            .args(["-k", ""])
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("postgres is required for PostgreSQL integration");
        let cluster = Self {
            child,
            directory,
            port,
        };
        for _ in 0..100 {
            if Client::connect(&cluster.parameters("postgres"), NoTls).is_ok() {
                return cluster;
            }
            thread::sleep(Duration::from_millis(50));
        }
        panic!("PostgreSQL test cluster did not become ready");
    }

    fn parameters(&self, user: &str) -> String {
        format!(
            "host=127.0.0.1 port={} user={} dbname=postgres connect_timeout=2",
            self.port, user
        )
    }

    fn connection_url(&self) -> String {
        format!("postgresql://postgres@127.0.0.1:{}/postgres", self.port)
    }

    fn bootstrap_external(&self) {
        let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let package =
            workspace.join("cadenza-environment/packages/environment-bootstrap");
        let build = Command::new("npm")
            .args(["run", "build"])
            .current_dir(&package)
            .status()
            .unwrap();
        assert!(build.success(), "environment bootstrap build failed");
        let bootstrap = Command::new("node")
            .arg("tests/bootstrap-external.mjs")
            .arg(self.connection_url())
            .current_dir(package)
            .status()
            .unwrap();
        assert!(bootstrap.success(), "external environment bootstrap failed");
    }

    fn retire_bootstrap_owner(&self) {
        let mut admin = Client::connect(&self.parameters("postgres"), NoTls).unwrap();
        admin
            .batch_execute("ALTER ROLE cadenza_test_bootstrap_owner NOLOGIN")
            .unwrap();
        admin
            .execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = $1 AND pid <> pg_backend_pid()",
                &[&"cadenza_test_bootstrap_owner"],
            )
            .unwrap();
        let sessions = admin
            .query_one(
                "SELECT count(*)::bigint FROM pg_stat_activity WHERE usename = $1",
                &[&"cadenza_test_bootstrap_owner"],
            )
            .unwrap()
            .get::<_, i64>(0);
        assert_eq!(sessions, 0);
        assert!(
            Client::connect(&self.parameters("cadenza_test_bootstrap_owner"), NoTls)
                .is_err(),
            "retired bootstrap owner unexpectedly authenticated"
        );
    }

    fn operational_state(&self) -> (String, String, i64) {
        let mut admin = Client::connect(&self.parameters("postgres"), NoTls).unwrap();
        let row = admin
            .query_one(
                "SELECT e.bootstrap_state, o.operational_state, e.authority_revision FROM cadenza.environment e JOIN cadenza.environment_operational_state o USING (environment_key)",
                &[],
            )
            .unwrap();
        (row.get(0), row.get(1), row.get(2))
    }
}

fn prepare_postgres_directory(directory: &Path) {
    #[cfg(target_os = "linux")]
    if unsafe { libc::geteuid() } == 0 {
        let user =
            std::env::var("SUDO_USER").expect("root PostgreSQL proof requires SUDO_USER");
        let status = Command::new("chown")
            .args(["-R", &format!("{user}:{user}"), directory.to_str().unwrap()])
            .status()
            .unwrap();
        assert!(
            status.success(),
            "failed to assign PostgreSQL test directory"
        );
    }
    #[cfg(not(target_os = "linux"))]
    let _ = directory;
}

fn postgres_command(program: &str) -> Command {
    #[cfg(target_os = "linux")]
    if unsafe { libc::geteuid() } == 0 {
        let user =
            std::env::var("SUDO_USER").expect("root PostgreSQL proof requires SUDO_USER");
        let executable = std::env::var_os("PATH")
            .and_then(|path| {
                std::env::split_paths(&path)
                    .map(|directory| directory.join(program))
                    .find(|candidate| candidate.is_file())
            })
            .unwrap_or_else(|| panic!("{program} is absent from PATH"));
        let mut command = Command::new("/usr/sbin/runuser");
        command.args(["--user", &user, "--"]);
        command.arg(executable);
        return command;
    }
    Command::new(program)
}

impl Drop for PostgresTestCluster {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.directory);
    }
}
