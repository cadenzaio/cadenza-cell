use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs;
#[cfg(target_os = "linux")]
use std::io;
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
#[cfg(target_os = "linux")]
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::{Child, Command};
use std::rc::Rc;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
#[cfg(target_os = "linux")]
use cadenza_cell::LauncherPolicy;
use cadenza_cell::{
    build_source_isolated_plan, ArtifactIdentity, CellError, CellGenerationIdentity,
    CellIdentity, CellOrchestrator, ChamberClient, ChamberRecord, ChamberServiceState,
    ContainmentLimits, ContainmentPlan, ContainmentPlanRequest, DirectRouteGroup,
    DisconnectedPeerTransport, DistributionExecutionEvidence,
    DistributionExecutionEvidenceSink, Ed25519CellSigner, HostMetaAuthority,
    ManagedChamberClient, RouteMemberBinding, RouteSelection,
};
use cadenza_chamber::{
    activation_issuer_delegation_digest, canonical_bytes,
    operational_activation_grant_digest, runtime_support_digest,
    serve_cell_connection_with_runtime_config, ActivationAuthority,
    ActivationAuthorityProof, ActivationAuthorityReader, ActivationEnvelope,
    ActivationIssuerDelegation, ActivationIssuerDelegationAttestation, ArtifactReference,
    ArtifactResolver, AuthorityAccessBroker, BootstrapKeyResolution, CapabilityMount,
    CapabilityProvider, ChamberError, ChamberEvidence, ChamberIdentity, ChamberLane,
    ContainedRuntimeConfig, ContainmentAttestation, ContainmentMode, ContainmentProvider,
    CurrentActivationAssignment, DelegationOutcomeKind, DelegationRequest,
    DirectRouteGroup as ChamberRouteGroup, EvidenceKind, EvidenceSink,
    OperationalActivationGrant, OperationalActivationGrantAttestation, ResolvedArtifact,
    RuntimeCallable, RuntimeComponentDigests, RuntimeComponentProvider,
    RuntimeRequirement, RuntimeSlice, RuntimeSupportManifest, RuntimeTaskDefinition,
    RuntimeTaskKind, RuntimeTaskWiring, SignalForwarderDescriptor, TargetProxyDescriptor,
    TrustResolver, SOURCE_SLICE_HANDLER_KEY,
};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

struct AcceptEvidence;

impl DistributionExecutionEvidenceSink for AcceptEvidence {
    fn append_distribution_execution_evidence(
        &self,
        _evidence: &DistributionExecutionEvidence,
    ) -> Result<(), CellError> {
        Ok(())
    }
}

#[test]
fn operational_source_chambers_route_signal_delegate_and_replace_over_real_protocol() {
    let paths = RuntimePaths::resolve();
    let generation = CellGenerationIdentity {
        environment_key: "environment.local.primary".to_owned(),
        cell_key: "cell.local.primary.1".to_owned(),
        cell_generation_key: "cell-generation.local.primary.0001".to_owned(),
    };
    let mut orchestrator = CellOrchestrator::new(
        HostMetaAuthority::new(generation.clone()).unwrap(),
        Box::new(DisconnectedPeerTransport),
        Arc::new(AcceptEvidence),
    );

    let source = start_chamber(
        &paths,
        &generation,
        ChamberSpec::source("chamber.business.source.1"),
    );
    let target = start_chamber(
        &paths,
        &generation,
        ChamberSpec::target("chamber.business.target.1", 42),
    );
    let audit = start_chamber(
        &paths,
        &generation,
        ChamberSpec::audit("chamber.meta.audit.1"),
    );
    let audit_evidence = Rc::clone(&audit.evidence);
    let servers = vec![source.server, target.server, audit.server];

    orchestrator
        .register_ready(source.record, source.control)
        .unwrap();
    orchestrator
        .register_ready(target.record, target.control)
        .unwrap();
    orchestrator
        .register_ready(audit.record, audit.control)
        .unwrap();
    bind_local_route_member(
        &mut orchestrator,
        "route-member.business.target.1",
        "chamber.business.target.1",
        "task",
        "task.calculate-total",
    );
    bind_local_route_member(
        &mut orchestrator,
        "route-member.meta.audit.1",
        "chamber.meta.audit.1",
        "signal",
        "business.order.created",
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
            vec![ChamberRouteGroup {
                route_group_key: "route.signal.order-created.audit".to_owned(),
                candidate_route_member_keys: vec!["route-member.meta.audit.1".to_owned()],
                selection: RouteSelection::SingleFixed,
                route_epoch: 1,
            }],
        )
        .unwrap();

    let first = orchestrator
        .delegate_to_chamber(
            "chamber.business.source.1",
            delegation("request.proxy.1", "task.internal.proxy-calculate-total"),
        )
        .unwrap();
    assert_eq!(first.outcome, DelegationOutcomeKind::Fulfilled);
    assert!(contains_number(first.result.as_ref().unwrap(), "total", 42));

    let signal = orchestrator
        .delegate_to_chamber(
            "chamber.business.source.1",
            delegation("request.signal.1", "task.emit-order-created"),
        )
        .unwrap();
    assert_eq!(signal.outcome, DelegationOutcomeKind::Fulfilled);
    wait_for_signal_ingress(&audit_evidence);

    let successor = start_chamber(
        &paths,
        &generation,
        ChamberSpec::target("chamber.business.target.2", 84),
    );
    let successor_server = successor.server;
    orchestrator
        .replace_chamber(
            "chamber.business.target.1",
            successor.record,
            successor.control,
        )
        .unwrap();

    let replaced = orchestrator
        .delegate_to_chamber(
            "chamber.business.source.1",
            delegation("request.proxy.2", "task.internal.proxy-calculate-total"),
        )
        .unwrap();
    assert_eq!(replaced.outcome, DelegationOutcomeKind::Fulfilled);
    assert!(contains_number(
        replaced.result.as_ref().unwrap(),
        "total",
        84
    ));
    assert_eq!(
        orchestrator.authority().chambers()["chamber.business.target.1"].state,
        ChamberServiceState::Stopped
    );
    assert!(orchestrator
        .authority()
        .is_execution_eligible("chamber.business.target.2"));

    orchestrator.stop_all().unwrap();
    for server in servers.into_iter().chain([successor_server]) {
        server.finish();
    }
}

fn wait_for_signal_ingress(evidence: &Rc<RefCell<Vec<ChamberEvidence>>>) {
    for _ in 0..100 {
        if evidence
            .borrow()
            .iter()
            .any(|item| item.kind == EvidenceKind::SignalIngress)
        {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("meta-support chamber did not record signal ingress");
}

fn delegation(ingress_key: &str, task_key: &str) -> DelegationRequest {
    DelegationRequest {
        ingress_key: ingress_key.to_owned(),
        task_key: task_key.to_owned(),
        context: json!({"order_id": 7}),
        initiating_subject: "subject.integration".to_owned(),
        runtime_principal: "principal.integration".to_owned(),
        trace_key: "trace.10000000-0000-4000-8000-000000000001".to_owned(),
        creates_trace: true,
        source_graph_execution_key: None,
        source_effect_key: None,
        source_inquiry_key: None,
        distribution_execution_key: None,
        transport_attempt_key: None,
        idempotency_key: format!("idempotency.{ingress_key}"),
        deadline_unix_ms: unix_time_ms() + 10_000,
        maximum_result_bytes: 1_048_576,
    }
}

fn contains_number(value: &Value, key: &str, expected: u64) -> bool {
    match value {
        Value::Object(object) => {
            object.get(key).and_then(Value::as_u64) == Some(expected)
                || object
                    .values()
                    .any(|value| contains_number(value, key, expected))
        }
        Value::Array(array) => array
            .iter()
            .any(|value| contains_number(value, key, expected)),
        _ => false,
    }
}

struct StartedChamber {
    record: ChamberRecord,
    control: Box<dyn cadenza_cell::ChamberControl>,
    evidence: Rc<RefCell<Vec<ChamberEvidence>>>,
    server: ChamberServer,
}

enum ChamberServer {
    Local(JoinHandle<Result<(), ChamberError>>),
    #[cfg(target_os = "linux")]
    Gvisor {
        child: Child,
        bundle_directory: PathBuf,
        bundle_id: String,
        memory_limit_bytes: u64,
        cpu_quota_micros: u64,
        pids_limit: u32,
    },
}

impl ChamberServer {
    fn finish(self) {
        match self {
            Self::Local(server) => server.join().unwrap().unwrap(),
            #[cfg(target_os = "linux")]
            Self::Gvisor {
                mut child,
                bundle_directory,
                ..
            } => {
                let status = child.wait().unwrap();
                assert!(status.success(), "runsc exited with {status}");
                fs::remove_dir_all(bundle_directory).unwrap();
            }
        }
    }

    fn verify_limits(&self) {
        #[cfg(target_os = "linux")]
        if let Self::Gvisor {
            bundle_id,
            memory_limit_bytes,
            cpu_quota_micros,
            pids_limit,
            ..
        } = self
        {
            let cgroup = find_cgroup(Path::new("/sys/fs/cgroup"), bundle_id, 0)
                .unwrap_or_else(|| panic!("cgroup for {bundle_id} was not created"));
            assert_eq!(
                fs::read_to_string(cgroup.join("memory.max"))
                    .unwrap()
                    .trim(),
                memory_limit_bytes.to_string()
            );
            assert_eq!(
                fs::read_to_string(cgroup.join("cpu.max")).unwrap().trim(),
                format!("{cpu_quota_micros} 100000")
            );
            assert_eq!(
                fs::read_to_string(cgroup.join("pids.max")).unwrap().trim(),
                pids_limit.to_string()
            );
        }
    }
}

fn start_chamber(
    paths: &RuntimePaths,
    generation: &CellGenerationIdentity,
    spec: ChamberSpec,
) -> StartedChamber {
    let components = paths.runtime_components();
    let chamber = ChamberIdentity {
        chamber_key: spec.chamber_key.clone(),
        cell_key: generation.cell_key.clone(),
        cell_generation_key: generation.cell_generation_key.clone(),
        environment_key: generation.environment_key.clone(),
        lane: spec.lane.clone(),
        image_revision: 1,
        image_epoch: spec.image_epoch,
        authority_revision: 7,
        projection_revision: 1,
    };
    let support = spec.runtime_support(components.adapter_artifact_digest.clone());
    let slice = spec.slice(&components);
    let observed_signal_keys = slice
        .tasks
        .iter()
        .flat_map(|task| task.wiring.observed_signals.iter().cloned())
        .collect();
    let artifact_bytes = canonical_bytes(&serde_json::to_value(slice).unwrap()).unwrap();
    let artifact = ResolvedArtifact {
        reference: ArtifactReference {
            artifact_key: format!("artifact.{}", spec.slice_key),
            artifact_digest: digest(&artifact_bytes),
            handler_key: SOURCE_SLICE_HANDLER_KEY.to_owned(),
        },
        bytes: artifact_bytes,
        provenance_ref: format!("authority-store://{}", spec.slice_key),
    };
    let authority = authority(&chamber, &spec, &artifact.reference);
    let nonce = format!("activation.{}", spec.chamber_key);
    let grant = signed_grant(
        &chamber,
        &nonce,
        &spec,
        &artifact.reference,
        &support,
        &authority,
    );
    let root_key = key_resolution(&authority.trust_root_public_key_ref, 12);
    let issuer_key = key_resolution("key://runtime/activation-issuer/1", 11);
    let (containment, cell_key, plan) = paths.containment(
        &chamber,
        &nonce,
        &artifact.reference,
        &components,
        &authority.cell_public_key_ref,
    );
    let evidence = Rc::new(RefCell::new(Vec::new()));
    let mut host = SourceHost {
        root_key,
        issuer_key,
        cell_key,
        authority,
        artifact,
        components: components.clone(),
        containment,
        evidence: Rc::clone(&evidence),
    };
    let envelope = ActivationEnvelope {
        chamber: chamber.clone(),
        activation_nonce: nonce,
        authority_proof: ActivationAuthorityProof::OperationalActivationGrant(Box::new(
            grant,
        )),
        runtime_support: support.clone(),
    };
    let (cell_io, chamber_io) = UnixStream::pair().unwrap();
    let server = match (&paths.gvisor, plan) {
        (Some(gvisor), Some(plan)) => gvisor.launch(chamber_io, &plan),
        (None, None) => {
            let runtime_config = paths.runtime_config();
            ChamberServer::Local(thread::spawn(move || {
                serve_cell_connection_with_runtime_config(
                    chamber_io,
                    1_048_576,
                    runtime_config,
                )
            }))
        }
        _ => panic!("gVisor runtime and containment plan must be configured together"),
    };
    let mut client = ChamberClient::new(cell_io, 1_048_576).unwrap();
    client.hello().unwrap();
    server.verify_limits();
    let image = client.prepare(envelope, &mut host).unwrap();
    let ready_digest = client.activate(&mut host).unwrap();
    assert_eq!(ready_digest, image.image_digest);
    let record = ChamberRecord {
        chamber_key: chamber.chamber_key,
        replica_key: "replica.integrated.1".to_owned(),
        source_slice_key: spec.slice_key,
        lane: chamber.lane,
        image_revision: chamber.image_revision,
        image_epoch: chamber.image_epoch,
        image_digest: image.image_digest,
        state: ChamberServiceState::Starting,
        support_slice_keys: support.support_slice_keys,
        declared_signal_keys: support
            .signal_forwarders
            .iter()
            .map(|item| item.signal_key.clone())
            .collect(),
        observed_signal_keys,
        declared_target_keys: support
            .target_proxies
            .iter()
            .map(|item| item.target_key.clone())
            .collect(),
    };
    StartedChamber {
        record,
        control: Box::new(ManagedChamberClient::new(client, host, DenyAuthority)),
        evidence,
        server,
    }
}

struct ChamberSpec {
    chamber_key: String,
    lane: ChamberLane,
    image_epoch: u64,
    slice_key: String,
    slice_version_key: String,
    tasks: Vec<RuntimeTaskDefinition>,
    signal_forwarders: Vec<SignalForwarderDescriptor>,
    target_proxies: Vec<TargetProxyDescriptor>,
}

impl ChamberSpec {
    fn source(chamber_key: &str) -> Self {
        Self {
            chamber_key: chamber_key.to_owned(),
            lane: ChamberLane::Business,
            image_epoch: 1,
            slice_key: "slice.business.source.v1".to_owned(),
            slice_version_key: "version.slice.business.source.0001".to_owned(),
            tasks: vec![task(
                "task.emit-order-created",
                "async (context, emit) => { await emit('business.order.created', context); return context; }",
                RuntimeTaskWiring {
                    emitted_signals: vec!["business.order.created".to_owned()],
                    ..RuntimeTaskWiring::default()
                },
            )],
            signal_forwarders: vec![SignalForwarderDescriptor {
                signal_key: "business.order.created".to_owned(),
                forwarding_task_key: "task.internal.forward-order-created".to_owned(),
            }],
            target_proxies: vec![TargetProxyDescriptor {
                target_key: "task.calculate-total".to_owned(),
                proxy_task_key: "task.internal.proxy-calculate-total".to_owned(),
                intent_names: vec![],
            }],
        }
    }

    fn target(chamber_key: &str, total: u64) -> Self {
        let suffix = chamber_key
            .rsplit('.')
            .next()
            .unwrap()
            .parse::<u64>()
            .unwrap();
        Self {
            chamber_key: chamber_key.to_owned(),
            lane: ChamberLane::Business,
            image_epoch: suffix,
            slice_key: format!("slice.business.target.v{suffix}"),
            slice_version_key: format!("version.slice.business.target.{suffix:04}"),
            tasks: vec![task(
                "task.calculate-total",
                &format!("(context) => ({{ ...context, total: {total} }})"),
                RuntimeTaskWiring::default(),
            )],
            signal_forwarders: vec![],
            target_proxies: vec![],
        }
    }

    fn audit(chamber_key: &str) -> Self {
        Self {
            chamber_key: chamber_key.to_owned(),
            lane: ChamberLane::MetaSupport,
            image_epoch: 1,
            slice_key: "slice.meta.audit.v1".to_owned(),
            slice_version_key: "version.slice.meta.audit.0001".to_owned(),
            tasks: vec![task(
                "task.audit-order-created",
                "(context) => ({ ...context, audited: true })",
                RuntimeTaskWiring {
                    observed_signals: vec!["business.order.created".to_owned()],
                    ..RuntimeTaskWiring::default()
                },
            )],
            signal_forwarders: vec![],
            target_proxies: vec![],
        }
    }

    fn runtime_support(&self, implementation_digest: String) -> RuntimeSupportManifest {
        let has_support =
            !self.signal_forwarders.is_empty() || !self.target_proxies.is_empty();
        RuntimeSupportManifest {
            implementation_digest,
            support_slice_keys: has_support
                .then(|| "slice.support.local-routing.v1".to_owned())
                .into_iter()
                .collect(),
            signal_forwarders: self.signal_forwarders.clone(),
            target_proxies: self.target_proxies.clone(),
            capability_facades: vec![],
        }
    }

    fn slice(&self, components: &RuntimeComponentDigests) -> RuntimeSlice {
        RuntimeSlice {
            slice_key: self.slice_key.clone(),
            slice_version_key: self.slice_version_key.clone(),
            dependency_lock_digest: components.dependency_lock_digest.clone(),
            core_artifact_digest: components.core_artifact_digest.clone(),
            tasks: self.tasks.clone(),
            helpers: vec![],
            globals: vec![],
            intents: vec![],
            actors: vec![],
        }
    }
}

fn task(key: &str, source: &str, wiring: RuntimeTaskWiring) -> RuntimeTaskDefinition {
    RuntimeTaskDefinition {
        key: key.to_owned(),
        version_key: format!("version.{key}.0001"),
        name: key.to_owned(),
        description: format!("Integration fixture {key}"),
        kind: RuntimeTaskKind::Task,
        handler: callable(&format!("{key}.handler"), source),
        option_callables: BTreeMap::new(),
        options: Map::new(),
        actor_binding: None,
        wiring,
    }
}

fn callable(slot: &str, source: &str) -> RuntimeCallable {
    RuntimeCallable {
        handler_slot: slot.to_owned(),
        language_id: "typescript".to_owned(),
        source_format: "expression".to_owned(),
        source: source.to_owned(),
        source_digest: digest(source.as_bytes()),
    }
}

fn authority(
    chamber: &ChamberIdentity,
    spec: &ChamberSpec,
    artifact: &ArtifactReference,
) -> ActivationAuthority {
    ActivationAuthority {
        environment_key: chamber.environment_key.clone(),
        authority_revision: chamber.authority_revision,
        trust_root_key_id: "root.environment.local.primary.1".to_owned(),
        trust_root_version: 1,
        trust_root_public_key_ref: "key://environment/local/primary/root/1".to_owned(),
        trust_root_status: "active".to_owned(),
        cell_key: chamber.cell_key.clone(),
        cell_public_key_ref: "key://cell/local/primary/1".to_owned(),
        cell_trust_profile: "standard".to_owned(),
        cell_status: "active".to_owned(),
        slice_key: spec.slice_key.clone(),
        slice_trust_profile: "pure".to_owned(),
        slice_version_key: spec.slice_version_key.clone(),
        slice_status: "active".to_owned(),
        artifact_key: artifact.artifact_key.clone(),
        artifact_digest: artifact.artifact_digest.clone(),
        runtime_id: "cadenza.runtime.typescript".to_owned(),
        adapter_version: "0.1.0".to_owned(),
        activation_policy_ref: "policy.activation.source.v1".to_owned(),
        activation_allowed: true,
        artifact_revoked: false,
        activation_assignment: Some(CurrentActivationAssignment {
            cell_generation_key: chamber.cell_generation_key.clone(),
            replica_key: format!("replica.{}", spec.chamber_key),
            assignment_epoch: chamber.image_epoch,
            member_chamber_key: chamber.chamber_key.clone(),
        }),
    }
}

fn signed_grant(
    chamber: &ChamberIdentity,
    nonce: &str,
    spec: &ChamberSpec,
    artifact: &ArtifactReference,
    support: &RuntimeSupportManifest,
    authority: &ActivationAuthority,
) -> OperationalActivationGrant {
    let now = unix_time_ms();
    let root_signing_key = SigningKey::from_bytes(&[12_u8; 32]);
    let issuer_signing_key = SigningKey::from_bytes(&[11_u8; 32]);
    let issuer_key = key_resolution("key://runtime/activation-issuer/1", 11);
    let issuer_spki = base64::engine::general_purpose::STANDARD
        .decode(&issuer_key.public_key_spki_base64)
        .unwrap();
    let mut issuer_delegation = ActivationIssuerDelegation {
        contract: "cadenza.activation-issuer-delegation".to_owned(),
        version: "0.1.0".to_owned(),
        delegation_key: "delegation.activation-issuer.0001".to_owned(),
        environment_key: chamber.environment_key.clone(),
        delegation_revision: 1,
        issuer_key_id: "key.activation-issuer.0001".to_owned(),
        issuer_public_key_ref: issuer_key.public_key_ref,
        issuer_public_key_digest: digest(&issuer_spki),
        key_purpose: "operational_activation".to_owned(),
        permission: "issue_operational_activation".to_owned(),
        supported_runtime_ids: vec![authority.runtime_id.clone()],
        supported_artifact_handler_keys: vec![artifact.handler_key.clone()],
        maximum_grant_lifetime_ms: 300_000,
        revocation_key: "revocation.activation-issuer.0001".to_owned(),
        issued_at_unix_ms: now.saturating_sub(2_000),
        expires_at_unix_ms: now + 120_000,
        trust_root_key_id: authority.trust_root_key_id.clone(),
        trust_root_version: authority.trust_root_version,
        trust_root_public_key_ref: authority.trust_root_public_key_ref.clone(),
        delegation_digest: String::new(),
        attestation: ActivationIssuerDelegationAttestation {
            signing_key_id: authority.trust_root_key_id.clone(),
            algorithm: "ed25519".to_owned(),
            signature: String::new(),
        },
    };
    issuer_delegation.delegation_digest =
        activation_issuer_delegation_digest(&issuer_delegation).unwrap();
    issuer_delegation.attestation.signature = format!(
        "base64:{}",
        base64::engine::general_purpose::STANDARD.encode(
            root_signing_key
                .sign(issuer_delegation.delegation_digest.as_bytes())
                .to_bytes()
        )
    );
    let mut grant = OperationalActivationGrant {
        contract: "cadenza.operational-activation-grant".to_owned(),
        version: "0.2.0".to_owned(),
        grant_key: format!("grant.{}", chamber.chamber_key),
        chamber: chamber.clone(),
        activation_nonce: nonce.to_owned(),
        authority_revision: authority.authority_revision,
        trust_root_key_id: authority.trust_root_key_id.clone(),
        trust_root_version: authority.trust_root_version,
        trust_root_public_key_ref: authority.trust_root_public_key_ref.clone(),
        issuer_delegation,
        cell_public_key_ref: authority.cell_public_key_ref.clone(),
        cell_trust_profile: authority.cell_trust_profile.clone(),
        replica_key: authority
            .activation_assignment
            .as_ref()
            .unwrap()
            .replica_key
            .clone(),
        assignment_epoch: authority
            .activation_assignment
            .as_ref()
            .unwrap()
            .assignment_epoch,
        member_chamber_key: chamber.chamber_key.clone(),
        slice_key: spec.slice_key.clone(),
        slice_object_key: spec
            .slice_key
            .trim_end_matches(".v1")
            .trim_end_matches(".v2")
            .to_owned(),
        slice_version_key: spec.slice_version_key.clone(),
        slice_trust_profile: authority.slice_trust_profile.clone(),
        artifact: artifact.clone(),
        runtime: RuntimeRequirement {
            runtime_id: authority.runtime_id.clone(),
            language_id: "typescript".to_owned(),
            adapter_version: authority.adapter_version.clone(),
            isolation: "chamber_process".to_owned(),
            execution_evidence_policy: Default::default(),
        },
        activation_policy_ref: authority.activation_policy_ref.clone(),
        required_capabilities: vec![],
        runtime_support_digest: runtime_support_digest(support).unwrap(),
        issued_at_unix_ms: now.saturating_sub(1_000),
        expires_at_unix_ms: now + 60_000,
        grant_digest: String::new(),
        attestation: OperationalActivationGrantAttestation {
            signing_key_id: "key.activation-issuer.0001".to_owned(),
            algorithm: "ed25519".to_owned(),
            signature: String::new(),
        },
    };
    grant.grant_digest = operational_activation_grant_digest(&grant).unwrap();
    let signature = issuer_signing_key.sign(grant.grant_digest.as_bytes());
    grant.attestation.signature = format!(
        "base64:{}",
        base64::engine::general_purpose::STANDARD.encode(signature.to_bytes())
    );
    grant
}

fn key_resolution(public_key_ref: &str, seed: u8) -> BootstrapKeyResolution {
    let signing_key = SigningKey::from_bytes(&[seed; 32]);
    let mut spki = vec![
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    spki.extend_from_slice(signing_key.verifying_key().as_bytes());
    BootstrapKeyResolution {
        public_key_ref: public_key_ref.to_owned(),
        algorithm: "ed25519".to_owned(),
        public_key_spki_base64: base64::engine::general_purpose::STANDARD.encode(spki),
    }
}

struct SourceHost {
    root_key: BootstrapKeyResolution,
    issuer_key: BootstrapKeyResolution,
    cell_key: Option<BootstrapKeyResolution>,
    authority: ActivationAuthority,
    artifact: ResolvedArtifact,
    components: RuntimeComponentDigests,
    containment: ContainmentAttestation,
    evidence: Rc<RefCell<Vec<ChamberEvidence>>>,
}

impl TrustResolver for SourceHost {
    fn resolve_public_key(
        &self,
        reference: &str,
    ) -> Result<BootstrapKeyResolution, ChamberError> {
        if let Some(cell_key) = &self.cell_key {
            if cell_key.public_key_ref == reference {
                return Ok(cell_key.clone());
            }
        }
        if reference == self.root_key.public_key_ref {
            return Ok(self.root_key.clone());
        }
        assert_eq!(reference, self.issuer_key.public_key_ref);
        Ok(self.issuer_key.clone())
    }
}

impl ActivationAuthorityReader for SourceHost {
    fn read_activation_authority(
        &self,
        environment: &str,
        slice: &str,
    ) -> Result<ActivationAuthority, ChamberError> {
        assert_eq!(environment, self.authority.environment_key);
        assert_eq!(slice, self.authority.slice_key);
        Ok(self.authority.clone())
    }
}

impl ContainmentProvider for SourceHost {
    fn containment_attestation(&self) -> Result<ContainmentAttestation, ChamberError> {
        Ok(self.containment.clone())
    }
}

impl CapabilityProvider for SourceHost {
    fn capability_mounts(&self) -> Result<Vec<CapabilityMount>, ChamberError> {
        Ok(vec![])
    }
}

impl RuntimeComponentProvider for SourceHost {
    fn runtime_component_digests(&self) -> Result<RuntimeComponentDigests, ChamberError> {
        Ok(self.components.clone())
    }
}

impl ArtifactResolver for SourceHost {
    fn resolve_artifact(
        &self,
        reference: &ArtifactReference,
    ) -> Result<ResolvedArtifact, ChamberError> {
        assert_eq!(reference, &self.artifact.reference);
        Ok(self.artifact.clone())
    }
}

impl EvidenceSink for SourceHost {
    fn append_evidence(&mut self, evidence: ChamberEvidence) -> Result<(), ChamberError> {
        self.evidence.borrow_mut().push(evidence);
        Ok(())
    }
}

struct DenyAuthority;

impl AuthorityAccessBroker for DenyAuthority {
    fn invoke(
        &mut self,
        _: &cadenza_chamber::AuthorityAccessRequest,
    ) -> Result<Value, ChamberError> {
        Err(ChamberError::new(
            cadenza_chamber::ChamberFailureCode::CapabilityDenied,
            "source chamber has no authority capability",
        ))
    }
}

#[derive(Clone)]
struct RuntimePaths {
    node: PathBuf,
    adapter_manifest: PathBuf,
    adapter_module: PathBuf,
    adapter_lock: PathBuf,
    core_module: PathBuf,
    gvisor: Option<GvisorRuntime>,
}

impl RuntimePaths {
    fn resolve() -> Self {
        let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let gvisor = GvisorRuntime::from_environment();
        let root = gvisor.as_ref().map(|runtime| runtime.rootfs.as_path());
        Self {
            node: fs::canonicalize(root.map_or_else(
                which_node,
                |root| root.join("opt/cadenza/bin/node"),
            ))
            .unwrap(),
            adapter_manifest: fs::canonicalize(root.map_or_else(
                || workspace.join("cadenza-chamber/adapters/typescript/artifact/adapter-artifact.json"),
                |root| root.join("opt/cadenza/adapters/typescript/artifact/adapter-artifact.json"),
            )).unwrap(),
            adapter_module: fs::canonicalize(root.map_or_else(
                || workspace.join("cadenza-chamber/adapters/typescript/artifact/dist/main.js"),
                |root| root.join("opt/cadenza/adapters/typescript/artifact/dist/main.js"),
            )).unwrap(),
            adapter_lock: fs::canonicalize(root.map_or_else(
                || workspace.join("cadenza-chamber/adapters/typescript/package-lock.json"),
                |root| root.join("opt/cadenza/adapters/typescript/package-lock.json"),
            )).unwrap(),
            core_module: fs::canonicalize(root.map_or_else(
                || workspace.join("cadenza/dist/index.mjs"),
                |root| root.join("opt/cadenza/core/index.mjs"),
            )).unwrap(),
            gvisor,
        }
    }

    fn runtime_components(&self) -> RuntimeComponentDigests {
        let chamber_executable = self.gvisor.as_ref().map_or_else(
            || std::env::current_exe().unwrap(),
            |runtime| runtime.rootfs.join("opt/cadenza/bin/cadenza-chamber"),
        );
        RuntimeComponentDigests {
            chamber_artifact_digest: digest_file(&chamber_executable),
            node_artifact_digest: digest_file(&self.node),
            core_artifact_digest: digest_file(&self.core_module),
            adapter_artifact_digest: digest_file(&self.adapter_manifest),
            dependency_lock_digest: digest_file(&self.adapter_lock),
        }
    }

    fn runtime_config(&self) -> ContainedRuntimeConfig {
        ContainedRuntimeConfig {
            node_executable: self.node.clone(),
            dependency_lock: self.adapter_lock.clone(),
            adapter_manifest: self.adapter_manifest.clone(),
            adapter_module: self.adapter_module.clone(),
            core_module: self.core_module.clone(),
            maximum_stderr_bytes: 65_536,
            request_timeout: Duration::from_secs(10),
        }
    }

    fn containment(
        &self,
        chamber: &ChamberIdentity,
        nonce: &str,
        artifact: &ArtifactReference,
        components: &RuntimeComponentDigests,
        cell_public_key_ref: &str,
    ) -> (
        ContainmentAttestation,
        Option<BootstrapKeyResolution>,
        Option<ContainmentPlan>,
    ) {
        let Some(gvisor) = &self.gvisor else {
            return (
                ContainmentAttestation {
                    mode: ContainmentMode::Conformance,
                    host_key: "host.conformance".to_owned(),
                    profile: "conformance_no_execution".to_owned(),
                    attestation_ref: "attestation://conformance/no-execution".to_owned(),
                    measurement: None,
                    signature_algorithm: None,
                    signature_base64: None,
                },
                None,
                None,
            );
        };
        let now = unix_time_ms();
        let artifacts = [
            (
                artifact.artifact_key.clone(),
                artifact.artifact_digest.clone(),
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
        .collect();
        let plan = build_source_isolated_plan(ContainmentPlanRequest {
            cell: CellIdentity {
                environment_key: chamber.environment_key.clone(),
                cell_key: chamber.cell_key.clone(),
                trust_profile: "trusted_control".to_owned(),
                cell_public_key_ref: cell_public_key_ref.to_owned(),
            },
            chamber_key: chamber.chamber_key.clone(),
            image_epoch: chamber.image_epoch,
            authority_revision: chamber.authority_revision,
            activation_nonce: nonce.to_owned(),
            runsc_digest: gvisor.runsc_digest.clone(),
            runsc_platform: "systrap".to_owned(),
            rootfs_digest: gvisor.rootfs_digest.clone(),
            artifacts,
            limits: ContainmentLimits {
                memory_limit_bytes: 268_435_456,
                cpu_quota_micros: 100_000,
                pids_limit: 128,
                maximum_stderr_bytes: 65_536,
                maximum_frame_bytes: 1_048_576,
            },
            issued_at_unix_ms: now.saturating_sub(1_000),
            expires_at_unix_ms: now + 180_000,
        })
        .unwrap();
        let signer =
            Ed25519CellSigner::from_seed(cell_public_key_ref.to_owned(), [19_u8; 32]);
        (
            signer.attest(&plan).unwrap(),
            Some(signer.public_key_resolution()),
            Some(plan),
        )
    }
}

#[derive(Clone)]
struct GvisorRuntime {
    rootfs: PathBuf,
    rootfs_digest: String,
    runsc_digest: String,
}

impl GvisorRuntime {
    fn from_environment() -> Option<Self> {
        #[cfg(target_os = "linux")]
        {
            let staging =
                PathBuf::from(std::env::var_os("CADENZA_GVISOR_ROOTFS_STAGING")?);
            assert_eq!(
                unsafe { libc::geteuid() },
                0,
                "gVisor proof must run as root"
            );
            let rootfs_digest = LauncherPolicy::digest_rootfs(&staging).unwrap();
            let rootfs = Path::new("/var/lib/cadenza/rootfs").join(format!(
                "sha256-{}",
                rootfs_digest.strip_prefix("sha256:").unwrap()
            ));
            if !rootfs.exists() {
                fs::create_dir_all(&rootfs).unwrap();
                let status = Command::new("cp")
                    .args(["-a", "--"])
                    .arg(staging.join("."))
                    .arg(&rootfs)
                    .status()
                    .unwrap();
                assert!(status.success(), "rootfs installation failed with {status}");
            }
            Some(Self {
                rootfs,
                rootfs_digest,
                runsc_digest: std::env::var("CADENZA_RUNSC_DIGEST")
                    .expect("CADENZA_RUNSC_DIGEST is required with the gVisor rootfs"),
            })
        }
        #[cfg(not(target_os = "linux"))]
        None
    }

    fn launch(&self, _chamber_io: UnixStream, _plan: &ContainmentPlan) -> ChamberServer {
        #[cfg(target_os = "linux")]
        {
            let invocation = LauncherPolicy::prepare_verified(_plan).unwrap();
            if invocation.bundle_directory.exists() {
                fs::remove_dir_all(&invocation.bundle_directory).unwrap();
            }
            fs::create_dir_all(&invocation.bundle_directory).unwrap();
            fs::write(
                invocation.bundle_directory.join("config.json"),
                serde_json::to_vec(&_plan.oci).unwrap(),
            )
            .unwrap();
            let source_fd = _chamber_io.as_raw_fd();
            let mut command = Command::new(&invocation.executable);
            command.args(&invocation.arguments);
            unsafe {
                command.pre_exec(move || {
                    if libc::dup2(source_fd, 3) < 0
                        || libc::fcntl(3, libc::F_SETFD, 0) < 0
                    {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            let child = command.spawn().unwrap();
            drop(_chamber_io);
            ChamberServer::Gvisor {
                child,
                bundle_directory: invocation.bundle_directory,
                bundle_id: _plan.bundle_id.clone(),
                memory_limit_bytes: _plan.measurement.memory_limit_bytes,
                cpu_quota_micros: _plan.measurement.cpu_quota_micros,
                pids_limit: _plan.measurement.pids_limit,
            }
        }
        #[cfg(not(target_os = "linux"))]
        unreachable!("gVisor runtime is Linux-only")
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

fn which_node() -> PathBuf {
    let output = std::process::Command::new("which")
        .arg("node")
        .output()
        .unwrap();
    assert!(output.status.success());
    PathBuf::from(String::from_utf8(output.stdout).unwrap().trim())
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

fn digest_file(path: &Path) -> String {
    digest(&fs::read(path).unwrap())
}

fn bind_local_route_member(
    orchestrator: &mut CellOrchestrator,
    route_member_key: &str,
    chamber_key: &str,
    responsibility_kind: &str,
    responsibility_key: &str,
) {
    let chamber = orchestrator.authority().chambers()[chamber_key].clone();
    let generation = orchestrator.authority().generation().clone();
    orchestrator
        .bind_route_member(RouteMemberBinding {
            route_member_key: route_member_key.to_owned(),
            unit_key: "unit.local.integration".to_owned(),
            unit_definition_revision: 1,
            replica_key: "replica.local.integration.0001".to_owned(),
            target_cell_key: generation.cell_key,
            target_cell_generation_key: generation.cell_generation_key,
            target_slice_key: "slice.local.integration".to_owned(),
            target_chamber_key: chamber_key.to_owned(),
            target_image_digest: chamber.image_digest,
            target_image_epoch: chamber.image_epoch,
            assignment_epoch: 1,
            responsibility_kind: responsibility_kind.to_owned(),
            responsibility_key: responsibility_key.to_owned(),
            lane: chamber.lane,
            valid_until_unix_ms: 4_000_000_000_000,
        })
        .unwrap();
}

fn digest(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}
