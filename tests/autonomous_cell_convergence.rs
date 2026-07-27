#![cfg(target_os = "linux")]
#![recursion_limit = "256"]

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::mem;
use std::net::{TcpListener, TcpStream};
use std::ops::{Deref, DerefMut};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{chown, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use cadenza_cell::{
    ActivationIssuerServiceConfig, CellGenerationIdentity, CellHostConfig,
    CellHostControl, CellHostConvergenceConfig, CellHostPeerConfig,
    CellHostRuntimeContainment, CellHostStatus, CellSupplySupervisorConfig,
    CellTransportIdentity, ContainmentLimits, Ed25519CellSigner, LauncherPolicy,
    LauncherServiceConfig, LocalCellSupplyProfile, LocalProfileMember,
    ACTIVATION_ISSUER_PROTOCOL_VERSION, MAXIMUM_CHAMBER_CONTAINMENT_LIFETIME_MS,
};
use cadenza_chamber::{
    canonical_bytes, canonical_sha256, runtime_support_digest, ArtifactReference,
    BootstrapKeyResolution, CapabilityMount, ChamberLane, DelegationOutcomeKind,
    DelegationRequest, ResolvedArtifact, RuntimeActorAccess, RuntimeActorBinding,
    RuntimeActorDefinition, RuntimeActorInteraction, RuntimeActorRole, RuntimeCallable,
    RuntimeComponentDigests, RuntimeSlice, RuntimeSupportManifest, RuntimeTaskDefinition,
    RuntimeTaskKind, RuntimeTaskWiring, SignalForwarderDescriptor, TargetProxyDescriptor,
    SOURCE_SLICE_HANDLER_KEY,
};
use postgres::{Client, NoTls};
use rcgen::{CertificateParams, KeyPair, PublicKeyData, PKCS_ED25519};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

const ENVIRONMENT: &str = "environment.local.primary";
const SOURCE_CELL: &str = "cell.local.control.1";
const TARGET_CELL: &str = "cell.local.target.1";
const SECOND_TARGET_CELL: &str = "cell.local.target.2";
const SOURCE_GENERATION: &str = "cell-generation.local.control.0001";
const TARGET_GENERATION: &str = "cell-generation.local.target.0001";
const RESTARTED_SOURCE_GENERATION: &str = "cell-generation.local.control.0002";
const RESTARTED_TARGET_GENERATION: &str = "cell-generation.local.target.0002";
const SOURCE_CHAMBER: &str = "chamber.business.source.1";
const TARGET_CHAMBER: &str = "chamber.business.target.1";
const REFERENCE_CHAMBER: &str = "chamber.business.reference-order-pricing.1";
const AUDIT_CHAMBER: &str = "chamber.meta.audit.1";
const STEM_CHAMBER: &str = "chamber.meta.reconciliation-stem.1";
const SOURCE_REPLICA: &str = "replica.business.source.0001";
const TARGET_REPLICA: &str = "replica.business.target.0001";
const STEM_REPLICA: &str = "replica.meta.reconciliation-stem.0001";
const TARGET_TASK: &str = "task.calculate-total";
const REFERENCE_TASK: &str = "task.orders.distributed-validate";
const REFERENCE_PROXY_TASK: &str = "task.internal.proxy-reference-order-price";
const ACTOR_OBJECT: &str = "actor.business.counter";
const ACTOR_TASK: &str = "task.actor-counter-increment";
const ACTOR_PROXY_TASK: &str = "task.internal.proxy-actor-counter-increment";
const SIGNAL: &str = "business.order.created";
const HOST_CONTROL_CONTRACT: &str = "cadenza.cell-host-control";
const HOST_VERSION: &str = "0.1.0";
const CELL_UID: u32 = 501;
const CELL_GID: u32 = 988;
const ISSUER_UID: u32 = 502;
const SUPPLY_UID: u32 = 503;
const SUPPLY_PROVIDER: &str = "provider.local.cell-supply.1";
const SUPPLY_PROFILE_ONE: &str = "profile.local.cell-supply.target.1";
const SUPPLY_PROFILE_TWO: &str = "profile.local.cell-supply.target.2";
const ACTOR_ASSIGNMENT_ROLE: &str = "cadenza_actor_assignment_proof";
const ACTOR_HYDRATION_ROLE: &str = "cadenza_actor_hydration_proof";
const ACTOR_COMMIT_ROLE: &str = "cadenza_actor_commit_proof";
const ACTOR_OUTCOME_ROLE: &str = "cadenza_actor_outcome_proof";
const RUNSC: &str = "/usr/local/libexec/cadenza/runsc";
const LAUNCHER_CONFIG: &str = "/etc/cadenza/launcher-v0.json";
const PROOF_CONFIG_ENV: &str = "CADENZA_PRIVILEGED_PROOF_CONFIG";
const DEFAULT_PROOF_CONVERGENCE_TIMEOUT_SECONDS: u64 = 180;
const MAXIMUM_PROOF_CONVERGENCE_TIMEOUT_SECONDS: u64 = 900;

#[test]
fn proof_convergence_timeout_is_explicitly_bounded() {
    assert_eq!(
        parse_proof_convergence_timeout(None),
        Duration::from_secs(180)
    );
    assert_eq!(
        parse_proof_convergence_timeout(Some("600")),
        Duration::from_secs(600)
    );
    for invalid in ["invalid", "179", "901"] {
        assert!(
            std::panic::catch_unwind(|| parse_proof_convergence_timeout(Some(invalid)))
                .is_err()
        );
    }
}

#[test]
#[ignore = "requires the approved root Linux gVisor proof environment"]
fn two_real_cells_converge_database_authority_without_lifecycle_commands() {
    assert_eq!(unsafe { libc::geteuid() }, 0, "proof must run as root");
    let rootfs_staging = PathBuf::from(
        std::env::var_os("CADENZA_GVISOR_ROOTFS_STAGING")
            .expect("CADENZA_GVISOR_ROOTFS_STAGING is required"),
    );
    let admin_database_url = required_env("CADENZA_TWO_CELL_ADMIN_DATABASE_URL");
    let runtime_database_url = required_env("CADENZA_TWO_CELL_RUNTIME_DATABASE_URL");
    let convergence_database_url =
        required_env("CADENZA_TWO_CELL_CONVERGENCE_DATABASE_URL");
    let observation_database_url =
        required_env("CADENZA_TWO_CELL_OBSERVATION_DATABASE_URL");
    let issuer_database_url = required_env("CADENZA_TWO_CELL_ISSUER_DATABASE_URL");
    let ledger_database_url = required_env("CADENZA_TWO_CELL_LEDGER_DATABASE_URL");
    let authority_gateway_database_url =
        required_env("CADENZA_TWO_CELL_AUTHORITY_GATEWAY_DATABASE_URL");
    let reconciliation_database_url =
        required_env("CADENZA_TWO_CELL_RECONCILIATION_DATABASE_URL");
    let stem_recovery_database_url =
        required_env("CADENZA_TWO_CELL_STEM_RECOVERY_DATABASE_URL");
    let runtime_role = required_env("CADENZA_TWO_CELL_RUNTIME_ROLE");
    let runtime_password = required_env("CADENZA_TWO_CELL_RUNTIME_PASSWORD");
    let convergence_role = required_env("CADENZA_TWO_CELL_CONVERGENCE_ROLE");
    let convergence_password = required_env("CADENZA_TWO_CELL_CONVERGENCE_PASSWORD");
    let observation_role = required_env("CADENZA_TWO_CELL_OBSERVATION_ROLE");
    let observation_password = required_env("CADENZA_TWO_CELL_OBSERVATION_PASSWORD");
    let issuer_role = required_env("CADENZA_TWO_CELL_ISSUER_ROLE");
    let issuer_password = required_env("CADENZA_TWO_CELL_ISSUER_PASSWORD");
    let ledger_role = required_env("CADENZA_TWO_CELL_LEDGER_ROLE");
    let ledger_password = required_env("CADENZA_TWO_CELL_LEDGER_PASSWORD");
    let authority_gateway_role = required_env("CADENZA_TWO_CELL_AUTHORITY_GATEWAY_ROLE");
    let authority_gateway_password =
        required_env("CADENZA_TWO_CELL_AUTHORITY_GATEWAY_PASSWORD");
    let reconciliation_role = required_env("CADENZA_TWO_CELL_RECONCILIATION_ROLE");
    let reconciliation_password =
        required_env("CADENZA_TWO_CELL_RECONCILIATION_PASSWORD");
    let stem_recovery_role = required_env("CADENZA_TWO_CELL_STEM_RECOVERY_ROLE");
    let stem_recovery_password = required_env("CADENZA_TWO_CELL_STEM_RECOVERY_PASSWORD");
    let actor_databases = ActorDatabaseCredentials::from_runtime(
        &runtime_database_url,
        &runtime_role,
        &runtime_password,
    );
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let temporary = ProofDirectory::new();
    clean_runtime_baseline();

    let components = runtime_components(&rootfs_staging);
    let rootfs_digest = LauncherPolicy::digest_rootfs(&rootfs_staging).unwrap();
    install_rootfs(&rootfs_staging, &rootfs_digest);
    let runsc_digest = digest_file(Path::new(RUNSC));
    let reference_artifact =
        PathBuf::from(required_env("CADENZA_REFERENCE_ORDER_PRICING_ARTIFACT"));
    let source_spec = SourceSpec::source(SOURCE_CHAMBER, &components)
        .with_actor_proxy()
        .with_target_proxy(REFERENCE_TASK, REFERENCE_PROXY_TASK);
    let target_spec =
        SourceSpec::target(TARGET_CHAMBER, &components).with_counter_actor();
    let reference_spec = SourceSpec::reference_order_pricing(
        REFERENCE_CHAMBER,
        &reference_artifact,
        &components,
    );
    let audit_spec = SourceSpec::audit(AUDIT_CHAMBER, &components);
    let stem_spec = SourceSpec::stem(STEM_CHAMBER, &components);
    let source_transport =
        TransportMaterial::new("source", SOURCE_CELL, SOURCE_GENERATION);
    let target_transport =
        TransportMaterial::new("target", TARGET_CELL, TARGET_GENERATION);
    let source_signer = Ed25519CellSigner::from_seed(
        "keyref://cell/local/control/1/control",
        [31_u8; 32],
    );
    let target_signer =
        Ed25519CellSigner::from_seed("keyref://cell/local/target/1/control", [32_u8; 32]);
    let source_evidence = EvidenceMaterial::new("source", [41_u8; 32]);
    let target_evidence = EvidenceMaterial::new("target", [42_u8; 32]);
    let source_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let source_endpoint = source_listener.local_addr().unwrap().to_string();
    let target_endpoint = target_listener.local_addr().unwrap().to_string();

    let setup_input = temporary.path.join("authority-input.json");
    let setup_output = temporary.path.join("authority-output.json");
    let mut setup_value = authority_setup(
        &admin_database_url,
        &runtime_role,
        &runtime_password,
        &convergence_role,
        &convergence_password,
        &observation_role,
        &observation_password,
        &issuer_role,
        &issuer_password,
        &ledger_role,
        &ledger_password,
        &authority_gateway_role,
        &authority_gateway_password,
        &reconciliation_role,
        &reconciliation_password,
        &stem_recovery_role,
        &stem_recovery_password,
        &source_transport,
        &target_transport,
        &source_signer,
        &target_signer,
        &source_evidence,
        &target_evidence,
        &source_endpoint,
        &target_endpoint,
        &components,
        [
            &source_spec,
            &target_spec,
            &reference_spec,
            &audit_spec,
            &stem_spec,
        ],
    );
    setup_value["target_cell"]["trust_profile"] = json!("trusted_control");
    setup_value["target_cell"]["slot_capacity"] = json!(4);
    setup_value["target_cell"]["capability_grants"] = json!([
        {"capability_key": "authority_access", "mode": "admin"},
        {"capability_key": "execution_evidence", "mode": "use"},
        {"capability_key": "execution_evidence_ledger", "mode": "use"},
        {"capability_key": "network_client", "mode": "use"},
        {"capability_key": "network_server", "mode": "use"},
        {"capability_key": "reconciliation_control", "mode": "use"}
    ]);
    write_json(&setup_input, &setup_value);
    let setup_script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/prepare_autonomous_cell_authority.mjs");
    let setup = Command::new("node")
        .args([
            setup_script.as_os_str(),
            setup_input.as_os_str(),
            setup_output.as_os_str(),
        ])
        .current_dir(workspace)
        .output()
        .unwrap();
    assert!(
        setup.status.success(),
        "authority setup failed: {}",
        String::from_utf8_lossy(&setup.stderr)
    );
    let authority: AuthorityOutput = read_json(&setup_output);

    let original_launcher_config = fs::read(LAUNCHER_CONFIG).ok();
    let source_launcher_path = temporary.path.join("launcher-source.sock");
    write_launcher_config(&source_signer, CELL_UID, CELL_GID);
    let mut source_launcher = start_launcher(&source_launcher_path);
    wait_for_process(&mut source_launcher, "source launcher");

    let target_launcher_path = temporary.path.join("launcher-target.sock");
    write_launcher_config(&target_signer, CELL_UID, CELL_GID);
    let mut target_launcher = start_launcher(&target_launcher_path);
    wait_for_process(&mut target_launcher, "target launcher");

    let issuer_path = temporary.path.join("activation-issuer.sock");
    let mut issuer = start_activation_issuer(
        &issuer_path,
        &issuer_database_url,
        &authority,
        &temporary.path,
        CELL_UID,
    );
    wait_for_process(&mut issuer, "activation issuer");

    let mut source_host = start_cell_host(HostLaunch {
        generation: generation(SOURCE_CELL, SOURCE_GENERATION),
        transport: &source_transport,
        peers: vec![&target_transport],
        control_seed: [31_u8; 32],
        evidence_seed: source_evidence.seed,
        listener: source_listener,
        database_credential: &runtime_database_url,
        convergence_database_credential: &convergence_database_url,
        observation_database_credential: &observation_database_url,
        ledger_database_credential: &ledger_database_url,
        authority_gateway_database_credential: &authority_gateway_database_url,
        reconciliation_database_credential: &reconciliation_database_url,
        supply_lifecycle_database_credential: "disabled",
        stem_recovery_database_credential: &stem_recovery_database_url,
        actor_assignment_database_credential: &actor_databases.assignment,
        actor_hydration_database_credential: &actor_databases.hydration,
        actor_commit_database_credential: &actor_databases.commit,
        actor_outcome_database_credential: &actor_databases.outcome,
        maximum_frame_bytes: 16_777_216,
        capability_mounts: trusted_control_mounts(),
        root_public_key: &authority.root_public_key,
        runtime_components: &components,
        runsc_digest: &runsc_digest,
        rootfs_digest: &rootfs_digest,
        launcher_path: &source_launcher_path,
        issuer_path: &issuer_path,
        directory: &temporary.path.join("source-host"),
    });
    let mut target_host = start_cell_host(HostLaunch {
        generation: generation(TARGET_CELL, TARGET_GENERATION),
        transport: &target_transport,
        peers: vec![&source_transport],
        control_seed: [32_u8; 32],
        evidence_seed: target_evidence.seed,
        listener: target_listener,
        database_credential: &runtime_database_url,
        convergence_database_credential: &convergence_database_url,
        observation_database_credential: &observation_database_url,
        ledger_database_credential: &ledger_database_url,
        authority_gateway_database_credential: &authority_gateway_database_url,
        reconciliation_database_credential: &reconciliation_database_url,
        supply_lifecycle_database_credential: "disabled",
        stem_recovery_database_credential: &stem_recovery_database_url,
        actor_assignment_database_credential: &actor_databases.assignment,
        actor_hydration_database_credential: &actor_databases.hydration,
        actor_commit_database_credential: &actor_databases.commit,
        actor_outcome_database_credential: &actor_databases.outcome,
        maximum_frame_bytes: 16_777_216,
        capability_mounts: trusted_control_mounts(),
        root_public_key: &authority.root_public_key,
        runtime_components: &components,
        runsc_digest: &runsc_digest,
        rootfs_digest: &rootfs_digest,
        launcher_path: &target_launcher_path,
        issuer_path: &issuer_path,
        directory: &temporary.path.join("target-host"),
    });

    source_host.ready();
    target_host.ready();
    wait_for_current_generation(&admin_database_url, SOURCE_CELL, SOURCE_GENERATION);
    acquire_initial_stem_lease(&admin_database_url, SOURCE_GENERATION);
    let ready = wait_for_ready_members(
        &admin_database_url,
        8,
        &[&source_host.stderr_path, &target_host.stderr_path],
    );
    let source_chamber_key = ready[&(
        SOURCE_REPLICA.to_owned(),
        "slice.business.source.v1".to_owned(),
    )]
        .clone();
    assert_eq!(
        route_members(&runtime_database_url, "task", TARGET_TASK, 1).len(),
        1
    );
    assert_eq!(
        route_members(&runtime_database_url, "task", REFERENCE_TASK, 1).len(),
        1
    );
    assert_eq!(
        route_members(&runtime_database_url, "task", ACTOR_TASK, 1).len(),
        1
    );
    assert_eq!(
        route_members(&runtime_database_url, "signal", SIGNAL, 1).len(),
        1
    );
    wait_for_applied_route_catalog(
        &admin_database_url,
        SOURCE_CELL,
        SOURCE_GENERATION,
        &[&source_host.stderr_path, &target_host.stderr_path],
    );

    let inquiry = source_host.delegate(
        "request.inquiry.autonomous.1",
        &source_chamber_key,
        "task.internal.proxy-calculate-total",
    );
    assert_eq!(
        inquiry.outcome,
        DelegationOutcomeKind::Fulfilled,
        "{inquiry:?}"
    );
    assert_eq!(inquiry.result.unwrap()["total"], 42);

    let reference_price = source_host.delegate_with_context(
        "request.reference-order-price.autonomous.1",
        &source_chamber_key,
        REFERENCE_PROXY_TASK,
        json!({
            "orderId": "order-1001",
            "currency": "EUR",
            "lines": [
                {"sku": "sku-lamp", "quantity": 2, "unitPriceCents": 2500},
                {"sku": "sku-desk", "quantity": 1, "unitPriceCents": 9000}
            ]
        }),
    );
    assert_eq!(
        reference_price.outcome,
        DelegationOutcomeKind::Fulfilled,
        "{reference_price:?}"
    );
    assert_eq!(
        reference_price.result.unwrap()["order"],
        json!({
            "orderId": "order-1001",
            "currency": "EUR",
            "totalCents": 14_000,
            "pricingStatus": "eligible"
        })
    );

    let actor_first = source_host.delegate(
        "request.actor.autonomous.1",
        &source_chamber_key,
        ACTOR_PROXY_TASK,
    );
    assert_eq!(
        actor_first.outcome,
        DelegationOutcomeKind::Fulfilled,
        "{actor_first:?}"
    );
    assert_eq!(actor_first.result.unwrap()["count"], 1);
    let first_actor_assignment = actor_assignment(&admin_database_url);
    assert_eq!(first_actor_assignment.epoch, 1);
    assert_eq!(first_actor_assignment.owner_cell_key, TARGET_CELL);
    assert_eq!(
        first_actor_assignment.owner_chamber_key,
        ready[&(
            TARGET_REPLICA.to_owned(),
            "slice.business.target.v1".to_owned(),
        )]
    );

    let source_observed_at = member_observed_at(
        &admin_database_url,
        SOURCE_REPLICA,
        "slice.business.source.v1",
        1,
    );
    let mut outage = DatabaseRoleOutage::begin(
        &admin_database_url,
        [
            runtime_role.as_str(),
            convergence_role.as_str(),
            observation_role.as_str(),
            issuer_role.as_str(),
            ledger_role.as_str(),
            authority_gateway_role.as_str(),
            reconciliation_role.as_str(),
            stem_recovery_role.as_str(),
        ],
    );
    replace_target_desired_state(
        &admin_database_url,
        2,
        2,
        [SOURCE_CELL, TARGET_CELL],
        "scale-up",
    );
    thread::sleep(Duration::from_secs(6));
    assert!(!member_status_exists(
        &admin_database_url,
        TARGET_REPLICA,
        "slice.business.target.v1",
        2,
        "ready",
    ));
    assert!(member_status_exists(
        &admin_database_url,
        TARGET_REPLICA,
        "slice.business.target.v1",
        1,
        "ready",
    ));
    let unavailable = source_host.delegate(
        "request.inquiry.autonomous.outage",
        &source_chamber_key,
        "task.internal.proxy-calculate-total",
    );
    assert_ne!(unavailable.outcome, DelegationOutcomeKind::Fulfilled);
    outage.recover();

    let scaled_replica = "replica.business.target.0002";
    wait_for_member_status(
        &admin_database_url,
        scaled_replica,
        "slice.business.target.v1",
        1,
        "ready",
        &[&source_host.stderr_path, &target_host.stderr_path],
    );
    wait_for_member_status(
        &admin_database_url,
        scaled_replica,
        "slice.meta.audit.v1",
        1,
        "ready",
        &[&source_host.stderr_path, &target_host.stderr_path],
    );
    wait_for_route_count(&runtime_database_url, "task", TARGET_TASK, 2);
    wait_for_member_renewal(
        &admin_database_url,
        SOURCE_REPLICA,
        "slice.business.source.v1",
        1,
        source_observed_at,
    );
    wait_for_applied_route_catalog(
        &admin_database_url,
        SOURCE_CELL,
        SOURCE_GENERATION,
        &[&source_host.stderr_path, &target_host.stderr_path],
    );
    let replaced = source_host.delegate(
        "request.inquiry.autonomous.2",
        &source_chamber_key,
        "task.internal.proxy-calculate-total",
    );
    assert_eq!(
        replaced.outcome,
        DelegationOutcomeKind::Fulfilled,
        "{replaced:?}"
    );
    let actor_stable = source_host.delegate(
        "request.actor.autonomous.stable",
        &source_chamber_key,
        ACTOR_PROXY_TASK,
    );
    assert_eq!(
        actor_stable.outcome,
        DelegationOutcomeKind::Fulfilled,
        "{actor_stable:?}"
    );
    assert_eq!(actor_stable.result.unwrap()["count"], 2);
    assert_eq!(
        actor_assignment(&admin_database_url),
        first_actor_assignment
    );

    replace_target_desired_state(&admin_database_url, 3, 1, [SOURCE_CELL], "reassign");
    wait_for_member_status(
        &admin_database_url,
        TARGET_REPLICA,
        "slice.business.target.v1",
        1,
        "stopped",
        &[&source_host.stderr_path, &target_host.stderr_path],
    );
    wait_for_route_count(&runtime_database_url, "task", TARGET_TASK, 1);
    wait_for_applied_route_catalog(
        &admin_database_url,
        SOURCE_CELL,
        SOURCE_GENERATION,
        &[&source_host.stderr_path, &target_host.stderr_path],
    );
    let reassigned = source_host.delegate(
        "request.inquiry.autonomous.reassigned",
        &source_chamber_key,
        "task.internal.proxy-calculate-total",
    );
    assert_eq!(
        reassigned.outcome,
        DelegationOutcomeKind::Fulfilled,
        "{reassigned:?}"
    );
    let actor_recovered = source_host.delegate(
        "request.actor.autonomous.recovered",
        &source_chamber_key,
        ACTOR_PROXY_TASK,
    );
    assert_eq!(
        actor_recovered.outcome,
        DelegationOutcomeKind::Fulfilled,
        "{actor_recovered:?}"
    );
    assert_eq!(actor_recovered.result.unwrap()["count"], 3);
    let recovered_assignment = actor_assignment(&admin_database_url);
    assert_eq!(recovered_assignment.epoch, 2);
    assert_eq!(recovered_assignment.owner_cell_key, SOURCE_CELL);
    assert_ne!(
        recovered_assignment.owner_chamber_key,
        first_actor_assignment.owner_chamber_key
    );
    assert_eq!(actor_state(&admin_database_url), (3, json!({"count": 3})));
    wait_for_actor_evidence(
        &admin_database_url,
        TARGET_GENERATION,
        "actor.assignment_relinquished",
        &[&source_host.stderr_path, &target_host.stderr_path],
    );
    wait_for_actor_evidence(
        &admin_database_url,
        SOURCE_GENERATION,
        "actor.assignment_created",
        &[&source_host.stderr_path, &target_host.stderr_path],
    );

    wait_for_reconciliation_quiescence(&admin_database_url);
    let plans_before_no_churn = reconciliation_plan_count(&admin_database_url);
    thread::sleep(Duration::from_secs(6));
    assert_eq!(
        reconciliation_plan_count(&admin_database_url),
        plans_before_no_churn
    );

    replace_target_desired_state(
        &admin_database_url,
        4,
        0,
        [SOURCE_CELL, TARGET_CELL],
        "scale-down",
    );
    wait_for_member_status(
        &admin_database_url,
        scaled_replica,
        "slice.business.target.v1",
        1,
        "stopped",
        &[&source_host.stderr_path, &target_host.stderr_path],
    );
    wait_for_empty_route(&runtime_database_url, "task", TARGET_TASK, 1);
    wait_for_applied_route_catalog(
        &admin_database_url,
        SOURCE_CELL,
        SOURCE_GENERATION,
        &[&source_host.stderr_path, &target_host.stderr_path],
    );

    source_host.terminate();
    target_host.terminate();
    drop(source_host);
    drop(target_host);
    wait_for_launcher_cleanup();

    let restarted_source_transport =
        source_transport.for_generation(RESTARTED_SOURCE_GENERATION);
    let restarted_target_transport =
        target_transport.for_generation(RESTARTED_TARGET_GENERATION);
    let source_listener = TcpListener::bind(&source_endpoint).unwrap();
    let target_listener = TcpListener::bind(&target_endpoint).unwrap();
    let mut source_host = start_cell_host(HostLaunch {
        generation: generation(SOURCE_CELL, RESTARTED_SOURCE_GENERATION),
        transport: &restarted_source_transport,
        peers: vec![&restarted_target_transport],
        control_seed: [31_u8; 32],
        evidence_seed: source_evidence.seed,
        listener: source_listener,
        database_credential: &runtime_database_url,
        convergence_database_credential: &convergence_database_url,
        observation_database_credential: &observation_database_url,
        ledger_database_credential: &ledger_database_url,
        authority_gateway_database_credential: &authority_gateway_database_url,
        reconciliation_database_credential: &reconciliation_database_url,
        supply_lifecycle_database_credential: "disabled",
        stem_recovery_database_credential: &stem_recovery_database_url,
        actor_assignment_database_credential: &actor_databases.assignment,
        actor_hydration_database_credential: &actor_databases.hydration,
        actor_commit_database_credential: &actor_databases.commit,
        actor_outcome_database_credential: &actor_databases.outcome,
        maximum_frame_bytes: 16_777_216,
        capability_mounts: trusted_control_mounts(),
        root_public_key: &authority.root_public_key,
        runtime_components: &components,
        runsc_digest: &runsc_digest,
        rootfs_digest: &rootfs_digest,
        launcher_path: &source_launcher_path,
        issuer_path: &issuer_path,
        directory: &temporary.path.join("source-host-restarted"),
    });
    let mut target_host = start_cell_host(HostLaunch {
        generation: generation(TARGET_CELL, RESTARTED_TARGET_GENERATION),
        transport: &restarted_target_transport,
        peers: vec![&restarted_source_transport],
        control_seed: [32_u8; 32],
        evidence_seed: target_evidence.seed,
        listener: target_listener,
        database_credential: &runtime_database_url,
        convergence_database_credential: &convergence_database_url,
        observation_database_credential: &observation_database_url,
        ledger_database_credential: &ledger_database_url,
        authority_gateway_database_credential: &authority_gateway_database_url,
        reconciliation_database_credential: &reconciliation_database_url,
        supply_lifecycle_database_credential: "disabled",
        stem_recovery_database_credential: &stem_recovery_database_url,
        actor_assignment_database_credential: &actor_databases.assignment,
        actor_hydration_database_credential: &actor_databases.hydration,
        actor_commit_database_credential: &actor_databases.commit,
        actor_outcome_database_credential: &actor_databases.outcome,
        maximum_frame_bytes: 16_777_216,
        capability_mounts: trusted_control_mounts(),
        root_public_key: &authority.root_public_key,
        runtime_components: &components,
        runsc_digest: &runsc_digest,
        rootfs_digest: &rootfs_digest,
        launcher_path: &target_launcher_path,
        issuer_path: &issuer_path,
        directory: &temporary.path.join("target-host-restarted"),
    });
    source_host.ready();
    target_host.ready();
    let restarted = wait_for_restarted_ready_members(
        &admin_database_url,
        5,
        &[&source_host.stderr_path, &target_host.stderr_path],
    );
    let source_chamber_key = restarted[&(
        SOURCE_REPLICA.to_owned(),
        "slice.business.source.v1".to_owned(),
    )]
        .clone();
    assert_ne!(
        source_chamber_key,
        ready[&(
            SOURCE_REPLICA.to_owned(),
            "slice.business.source.v1".to_owned(),
        )]
    );
    assert!(route_members(&runtime_database_url, "task", TARGET_TASK, 1).is_empty());

    wait_for_stem_recovery_owner(
        &admin_database_url,
        TARGET_CELL,
        RESTARTED_TARGET_GENERATION,
        2,
        &[&source_host.stderr_path, &target_host.stderr_path],
    );
    assert_stem_takeover_evidence(
        &admin_database_url,
        SOURCE_CELL,
        SOURCE_GENERATION,
        TARGET_CELL,
        RESTARTED_TARGET_GENERATION,
        "owner_generation_unavailable",
    );
    replace_target_desired_state(
        &admin_database_url,
        5,
        1,
        [TARGET_CELL],
        "post-stem-recovery",
    );
    wait_for_member_status(
        &admin_database_url,
        TARGET_REPLICA,
        "slice.business.target.v1",
        3,
        "ready",
        &[&source_host.stderr_path, &target_host.stderr_path],
    );
    wait_for_route_count(&runtime_database_url, "task", TARGET_TASK, 1);
    wait_for_applied_route_catalog(
        &admin_database_url,
        SOURCE_CELL,
        RESTARTED_SOURCE_GENERATION,
        &[&source_host.stderr_path, &target_host.stderr_path],
    );
    wait_for_applied_route_catalog(
        &admin_database_url,
        TARGET_CELL,
        RESTARTED_TARGET_GENERATION,
        &[&source_host.stderr_path, &target_host.stderr_path],
    );
    let recovered = source_host.delegate(
        "request.inquiry.autonomous.stem-recovered",
        &source_chamber_key,
        "task.internal.proxy-calculate-total",
    );
    assert_eq!(
        recovered.outcome,
        DelegationOutcomeKind::Fulfilled,
        "{recovered:?}"
    );
    assert_eq!(recovered.result.unwrap()["total"], 42);

    source_host.stop();
    target_host.stop();
    let _restarted_source_journal = source_host.finish();
    let _restarted_target_journal = target_host.finish();
    assert_ledger_generation_event(
        &admin_database_url,
        SOURCE_GENERATION,
        "distribution.completed",
    );
    assert_ledger_generation_event(
        &admin_database_url,
        TARGET_GENERATION,
        "transport.target_completed",
    );

    wait_for_launcher_cleanup();
    stop_child(&mut source_launcher);
    stop_child(&mut target_launcher);
    stop_child(&mut issuer);
    if let Some(config) = original_launcher_config {
        fs::write(LAUNCHER_CONFIG, config).unwrap();
    }
    assert_runtime_clean(&[source_endpoint, target_endpoint], &temporary.path);
}

#[test]
#[ignore = "requires the approved root Linux gVisor proof environment"]
fn desired_replica_state_supplies_and_releases_pre_enrolled_cells() {
    assert_eq!(unsafe { libc::geteuid() }, 0, "proof must run as root");
    let rootfs_staging = PathBuf::from(
        std::env::var_os("CADENZA_GVISOR_ROOTFS_STAGING")
            .expect("CADENZA_GVISOR_ROOTFS_STAGING is required"),
    );
    let admin_database_url = required_env("CADENZA_TWO_CELL_ADMIN_DATABASE_URL");
    let runtime_database_url = required_env("CADENZA_TWO_CELL_RUNTIME_DATABASE_URL");
    let convergence_database_url =
        required_env("CADENZA_TWO_CELL_CONVERGENCE_DATABASE_URL");
    let observation_database_url =
        required_env("CADENZA_TWO_CELL_OBSERVATION_DATABASE_URL");
    let issuer_database_url = required_env("CADENZA_TWO_CELL_ISSUER_DATABASE_URL");
    let ledger_database_url = required_env("CADENZA_TWO_CELL_LEDGER_DATABASE_URL");
    let authority_gateway_database_url =
        required_env("CADENZA_TWO_CELL_AUTHORITY_GATEWAY_DATABASE_URL");
    let reconciliation_database_url =
        required_env("CADENZA_TWO_CELL_RECONCILIATION_DATABASE_URL");
    let stem_recovery_database_url =
        required_env("CADENZA_TWO_CELL_STEM_RECOVERY_DATABASE_URL");
    let runtime_role = required_env("CADENZA_TWO_CELL_RUNTIME_ROLE");
    let runtime_password = required_env("CADENZA_TWO_CELL_RUNTIME_PASSWORD");
    let convergence_role = required_env("CADENZA_TWO_CELL_CONVERGENCE_ROLE");
    let convergence_password = required_env("CADENZA_TWO_CELL_CONVERGENCE_PASSWORD");
    let observation_role = required_env("CADENZA_TWO_CELL_OBSERVATION_ROLE");
    let observation_password = required_env("CADENZA_TWO_CELL_OBSERVATION_PASSWORD");
    let issuer_role = required_env("CADENZA_TWO_CELL_ISSUER_ROLE");
    let issuer_password = required_env("CADENZA_TWO_CELL_ISSUER_PASSWORD");
    let ledger_role = required_env("CADENZA_TWO_CELL_LEDGER_ROLE");
    let ledger_password = required_env("CADENZA_TWO_CELL_LEDGER_PASSWORD");
    let authority_gateway_role = required_env("CADENZA_TWO_CELL_AUTHORITY_GATEWAY_ROLE");
    let authority_gateway_password =
        required_env("CADENZA_TWO_CELL_AUTHORITY_GATEWAY_PASSWORD");
    let reconciliation_role = required_env("CADENZA_TWO_CELL_RECONCILIATION_ROLE");
    let reconciliation_password =
        required_env("CADENZA_TWO_CELL_RECONCILIATION_PASSWORD");
    let stem_recovery_role = required_env("CADENZA_TWO_CELL_STEM_RECOVERY_ROLE");
    let stem_recovery_password = required_env("CADENZA_TWO_CELL_STEM_RECOVERY_PASSWORD");
    let actor_databases = ActorDatabaseCredentials::from_runtime(
        &runtime_database_url,
        &runtime_role,
        &runtime_password,
    );
    let supply_provider_role = "cadenza_supply_provider_proof";
    let supply_provider_password =
        required_env("CADENZA_TWO_CELL_SUPPLY_PROVIDER_PASSWORD");
    let supply_lifecycle_role = "cadenza_supply_lifecycle_proof";
    let supply_lifecycle_password =
        required_env("CADENZA_TWO_CELL_SUPPLY_LIFECYCLE_PASSWORD");
    let supply_provider_database_url = runtime_database_url
        .replace(&runtime_role, supply_provider_role)
        .replace(&runtime_password, &supply_provider_password);
    let supply_lifecycle_database_url = runtime_database_url
        .replace(&runtime_role, supply_lifecycle_role)
        .replace(&runtime_password, &supply_lifecycle_password);
    assert_ne!(supply_provider_database_url, runtime_database_url);
    assert_ne!(supply_lifecycle_database_url, runtime_database_url);

    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let temporary = ProofDirectory::new();
    clean_runtime_baseline();
    let components = runtime_components(&rootfs_staging);
    let rootfs_digest = LauncherPolicy::digest_rootfs(&rootfs_staging).unwrap();
    install_rootfs(&rootfs_staging, &rootfs_digest);
    let runsc_digest = digest_file(Path::new(RUNSC));
    let source_spec = SourceSpec::source(SOURCE_CHAMBER, &components);
    let target_spec = SourceSpec::target(TARGET_CHAMBER, &components);
    let audit_spec = SourceSpec::audit(AUDIT_CHAMBER, &components);
    let stem_spec = SourceSpec::stem(STEM_CHAMBER, &components);

    let source_transport =
        TransportMaterial::new("source", SOURCE_CELL, SOURCE_GENERATION);
    let first_target_transport = TransportMaterial::new(
        "target",
        TARGET_CELL,
        "cell-generation.template.target.1",
    );
    let second_target_transport = TransportMaterial::new(
        "target-2",
        SECOND_TARGET_CELL,
        "cell-generation.template.target.2",
    );
    let source_signer = Ed25519CellSigner::from_seed(
        "keyref://cell/local/control/1/control",
        [31_u8; 32],
    );
    let first_target_signer =
        Ed25519CellSigner::from_seed("keyref://cell/local/target/1/control", [32_u8; 32]);
    let second_target_signer =
        Ed25519CellSigner::from_seed("keyref://cell/local/target/2/control", [33_u8; 32]);
    let source_evidence = EvidenceMaterial::new("source", [41_u8; 32]);
    let first_target_evidence = EvidenceMaterial::new("target", [42_u8; 32]);
    let second_target_evidence = EvidenceMaterial::new("target-2", [43_u8; 32]);
    let source_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let source_endpoint = source_listener.local_addr().unwrap().to_string();
    let first_target_endpoint = available_endpoint();
    let second_target_endpoint = available_endpoint();

    let mut setup = authority_setup(
        &admin_database_url,
        &runtime_role,
        &runtime_password,
        &convergence_role,
        &convergence_password,
        &observation_role,
        &observation_password,
        &issuer_role,
        &issuer_password,
        &ledger_role,
        &ledger_password,
        &authority_gateway_role,
        &authority_gateway_password,
        &reconciliation_role,
        &reconciliation_password,
        &stem_recovery_role,
        &stem_recovery_password,
        &source_transport,
        &first_target_transport,
        &source_signer,
        &first_target_signer,
        &source_evidence,
        &first_target_evidence,
        &source_endpoint,
        &first_target_endpoint,
        &components,
        [&source_spec, &target_spec, &audit_spec, &stem_spec],
    );
    setup["target_cell"]["slot_capacity"] = json!(2);
    let mut second_target = cell_setup(
        &second_target_transport,
        second_target_signer.public_key_ref(),
        &second_target_evidence,
        &second_target_endpoint,
    );
    second_target["slot_capacity"] = json!(2);
    setup["target_cells"] = json!([setup["target_cell"].clone(), second_target]);
    setup["supply_provider_role"] = json!(supply_provider_role);
    setup["supply_provider_password"] = json!(supply_provider_password);
    setup["supply_lifecycle_role"] = json!(supply_lifecycle_role);
    setup["supply_lifecycle_password"] = json!(supply_lifecycle_password);
    setup["placements"][2]
        .as_object_mut()
        .unwrap()
        .remove("assignment");
    setup["desired_states"][2]["desired_replica_count"] = json!(0);
    setup["desired_states"][2]["allowed_cell_keys"] =
        json!([TARGET_CELL, SECOND_TARGET_CELL]);

    let setup_input = temporary.path.join("supply-authority-input.json");
    let setup_output = temporary.path.join("supply-authority-output.json");
    write_json(&setup_input, &setup);
    let setup_script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/prepare_autonomous_cell_authority.mjs");
    let output = Command::new("node")
        .args([
            setup_script.as_os_str(),
            setup_input.as_os_str(),
            setup_output.as_os_str(),
        ])
        .current_dir(workspace)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "supply authority setup failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let authority: AuthorityOutput = read_json(&setup_output);

    let original_launcher_config = fs::read(LAUNCHER_CONFIG).ok();
    let source_launcher_path = temporary.path.join("launcher-source.sock");
    write_launcher_config(&source_signer, CELL_UID, CELL_GID);
    let mut source_launcher = start_launcher(&source_launcher_path);
    wait_for_process(&mut source_launcher, "source launcher");
    let first_target_launcher_path = temporary.path.join("launcher-target-1.sock");
    write_launcher_config(&first_target_signer, SUPPLY_UID, CELL_GID);
    let mut first_target_launcher = start_launcher(&first_target_launcher_path);
    wait_for_process(&mut first_target_launcher, "first supply launcher");
    let second_target_launcher_path = temporary.path.join("launcher-target-2.sock");
    write_launcher_config(&second_target_signer, SUPPLY_UID, CELL_GID);
    let mut second_target_launcher = start_launcher(&second_target_launcher_path);
    wait_for_process(&mut second_target_launcher, "second supply launcher");

    let source_issuer_path = temporary.path.join("activation-issuer-source.sock");
    let mut source_issuer = start_activation_issuer(
        &source_issuer_path,
        &issuer_database_url,
        &authority,
        &temporary.path.join("issuer-source"),
        CELL_UID,
    );
    wait_for_process(&mut source_issuer, "source activation issuer");
    let supply_issuer_path = temporary.path.join("activation-issuer-supply.sock");
    let mut supply_issuer = start_activation_issuer(
        &supply_issuer_path,
        &issuer_database_url,
        &authority,
        &temporary.path.join("issuer-supply"),
        SUPPLY_UID,
    );
    wait_for_process(&mut supply_issuer, "supply activation issuer");

    let mut source_host = start_cell_host(HostLaunch {
        generation: generation(SOURCE_CELL, SOURCE_GENERATION),
        transport: &source_transport,
        peers: vec![&first_target_transport, &second_target_transport],
        control_seed: [31_u8; 32],
        evidence_seed: source_evidence.seed,
        listener: source_listener,
        database_credential: &runtime_database_url,
        convergence_database_credential: &convergence_database_url,
        observation_database_credential: &observation_database_url,
        ledger_database_credential: &ledger_database_url,
        authority_gateway_database_credential: &authority_gateway_database_url,
        reconciliation_database_credential: &reconciliation_database_url,
        supply_lifecycle_database_credential: "disabled",
        stem_recovery_database_credential: &stem_recovery_database_url,
        actor_assignment_database_credential: &actor_databases.assignment,
        actor_hydration_database_credential: &actor_databases.hydration,
        actor_commit_database_credential: &actor_databases.commit,
        actor_outcome_database_credential: &actor_databases.outcome,
        maximum_frame_bytes: 16_777_216,
        capability_mounts: trusted_control_mounts(),
        root_public_key: &authority.root_public_key,
        runtime_components: &components,
        runsc_digest: &runsc_digest,
        rootfs_digest: &rootfs_digest,
        launcher_path: &source_launcher_path,
        issuer_path: &source_issuer_path,
        directory: &temporary.path.join("source-host"),
    });
    source_host.ready();
    acquire_initial_stem_lease(&admin_database_url, SOURCE_GENERATION);

    let profile_root = temporary.path.join("cell-supply-profiles");
    fs::create_dir(&profile_root).unwrap();
    fs::set_permissions(&profile_root, fs::Permissions::from_mode(0o700)).unwrap();
    chown(&profile_root, Some(SUPPLY_UID), Some(CELL_GID)).unwrap();
    let first_config = supply_host_config(
        TARGET_CELL,
        &first_target_transport,
        &[&source_transport],
        &authority.root_public_key,
        &components,
        &runsc_digest,
        &rootfs_digest,
    );
    let second_config = supply_host_config(
        SECOND_TARGET_CELL,
        &second_target_transport,
        &[&source_transport],
        &authority.root_public_key,
        &components,
        &runsc_digest,
        &rootfs_digest,
    );
    let first_profile_digest = provision_supply_profile(
        &profile_root,
        SUPPLY_PROFILE_ONE,
        TARGET_CELL,
        &first_config,
        &first_target_transport,
        [32_u8; 32],
        first_target_evidence.seed,
        &first_target_endpoint,
        &first_target_launcher_path,
        &supply_issuer_path,
        &runtime_database_url,
        &convergence_database_url,
        &observation_database_url,
        &ledger_database_url,
        &supply_lifecycle_database_url,
        &actor_databases,
    );
    let second_profile_digest = provision_supply_profile(
        &profile_root,
        SUPPLY_PROFILE_TWO,
        SECOND_TARGET_CELL,
        &second_config,
        &second_target_transport,
        [33_u8; 32],
        second_target_evidence.seed,
        &second_target_endpoint,
        &second_target_launcher_path,
        &supply_issuer_path,
        &runtime_database_url,
        &convergence_database_url,
        &observation_database_url,
        &ledger_database_url,
        &supply_lifecycle_database_url,
        &actor_databases,
    );
    let provider_seed = [71_u8; 32];
    register_supply_authority(
        &admin_database_url,
        &provider_public_key_digest(provider_seed),
        &[
            (SUPPLY_PROFILE_ONE, TARGET_CELL, &first_profile_digest),
            (
                SUPPLY_PROFILE_TWO,
                SECOND_TARGET_CELL,
                &second_profile_digest,
            ),
        ],
    );
    let mut supply = start_cell_supply(
        &profile_root,
        &supply_provider_database_url,
        provider_seed,
        "provider-generation.local.cell-supply.0001",
        &temporary.path.join("supply-provider-1"),
    );
    wait_for_process(&mut supply, "cell supply provider");
    wait_for_supply_provider_generation(&admin_database_url, 1);

    replace_target_desired_state(
        &admin_database_url,
        2,
        2,
        [TARGET_CELL, SECOND_TARGET_CELL],
        "supply-scale-up",
    );
    let first_generations = wait_for_supply_cell_generations(
        &admin_database_url,
        &[TARGET_CELL, SECOND_TARGET_CELL],
    );
    let ready =
        wait_for_ready_members(&admin_database_url, 10, &[&source_host.stderr_path]);
    let source_chamber_key = ready[&(
        SOURCE_REPLICA.to_owned(),
        "slice.business.source.v1".to_owned(),
    )]
        .clone();
    let retained_bundles = current_cell_bundle_ids(&admin_database_url, SOURCE_CELL);
    assert_eq!(retained_bundles.len(), 4);
    wait_for_route_count(&runtime_database_url, "task", TARGET_TASK, 2);
    wait_for_applied_route_catalog(
        &admin_database_url,
        SOURCE_CELL,
        SOURCE_GENERATION,
        &[&source_host.stderr_path],
    );
    for invocation_number in 1..=4 {
        let supplied = source_host.delegate(
            &format!("request.inquiry.supply.balance.{invocation_number}"),
            &source_chamber_key,
            "task.internal.proxy-calculate-total",
        );
        assert_eq!(
            supplied.outcome,
            DelegationOutcomeKind::Fulfilled,
            "{supplied:?}"
        );
        assert_eq!(
            supplied.result.unwrap(),
            json!({"order_id": 7, "total": 42})
        );
    }
    wait_for_balanced_replica_evidence(
        &admin_database_url,
        SOURCE_GENERATION,
        TARGET_CELL,
        SECOND_TARGET_CELL,
        &[&source_host.stderr_path],
    );
    assert!(ready.contains_key(&(
        "replica.business.target.0002".to_owned(),
        "slice.business.target.v1".to_owned(),
    )));

    let mut provider_outage = DatabaseRoleOutage::begin(
        &admin_database_url,
        [supply_provider_role, supply_lifecycle_role],
    );
    thread::sleep(Duration::from_secs(6));
    assert_eq!(
        wait_for_supply_cell_generations(
            &admin_database_url,
            &[TARGET_CELL, SECOND_TARGET_CELL]
        ),
        first_generations
    );
    provider_outage.recover();
    thread::sleep(Duration::from_secs(6));

    supply.kill().unwrap();
    supply.wait().unwrap();
    wait_for_launcher_bundles(&retained_bundles);
    let mut restarted_supply = start_cell_supply(
        &profile_root,
        &supply_provider_database_url,
        provider_seed,
        "provider-generation.local.cell-supply.0002",
        &temporary.path.join("supply-provider-2"),
    );
    wait_for_supply_provider_generation(&admin_database_url, 2);
    wait_for_process(&mut restarted_supply, "restarted cell supply provider");
    wait_for_replaced_supply_cell_generations(
        &admin_database_url,
        &[TARGET_CELL, SECOND_TARGET_CELL],
        &first_generations,
    );
    wait_for_ready_members(&admin_database_url, 10, &[&source_host.stderr_path]);
    wait_for_route_count(&runtime_database_url, "task", TARGET_TASK, 2);
    wait_for_applied_route_catalog(
        &admin_database_url,
        SOURCE_CELL,
        SOURCE_GENERATION,
        &[&source_host.stderr_path],
    );
    let after_restart = source_host.delegate(
        "request.inquiry.supply.after-restart",
        &source_chamber_key,
        "task.internal.proxy-calculate-total",
    );
    assert_eq!(
        after_restart.outcome,
        DelegationOutcomeKind::Fulfilled,
        "{after_restart:?}"
    );
    let first_target_assignment_epoch =
        current_assignment_epoch(&admin_database_url, TARGET_REPLICA, TARGET_CELL);
    let second_target_assignment_epoch = current_assignment_epoch(
        &admin_database_url,
        "replica.business.target.0002",
        SECOND_TARGET_CELL,
    );

    replace_target_desired_state(
        &admin_database_url,
        3,
        0,
        [TARGET_CELL, SECOND_TARGET_CELL],
        "supply-scale-down",
    );
    wait_for_member_status(
        &admin_database_url,
        TARGET_REPLICA,
        "slice.business.target.v1",
        first_target_assignment_epoch,
        "stopped",
        &[&source_host.stderr_path],
    );
    wait_for_member_status(
        &admin_database_url,
        "replica.business.target.0002",
        "slice.business.target.v1",
        second_target_assignment_epoch,
        "stopped",
        &[&source_host.stderr_path],
    );
    wait_for_empty_route(&runtime_database_url, "task", TARGET_TASK, 1);
    wait_for_supply_profiles_dormant(
        &admin_database_url,
        &[TARGET_CELL, SECOND_TARGET_CELL],
    );
    assert_supply_cells_stopped(&admin_database_url, &[TARGET_CELL, SECOND_TARGET_CELL]);

    stop_child(&mut restarted_supply);
    source_host.stop();
    let _source_journal = source_host.finish();
    wait_for_launcher_cleanup();
    stop_child(&mut source_launcher);
    stop_child(&mut first_target_launcher);
    stop_child(&mut second_target_launcher);
    stop_child(&mut source_issuer);
    stop_child(&mut supply_issuer);
    if let Some(config) = original_launcher_config {
        fs::write(LAUNCHER_CONFIG, config).unwrap();
    }
    assert_runtime_clean(
        &[
            source_endpoint,
            first_target_endpoint,
            second_target_endpoint,
        ],
        &temporary.path,
    );
}

#[test]
#[ignore = "requires the approved root Linux gVisor proof environment"]
fn scale_orchestration_survives_stem_loss_and_resupplies_fresh_capacity() {
    assert_eq!(unsafe { libc::geteuid() }, 0, "proof must run as root");
    let rootfs_staging = PathBuf::from(
        std::env::var_os("CADENZA_GVISOR_ROOTFS_STAGING")
            .expect("CADENZA_GVISOR_ROOTFS_STAGING is required"),
    );
    let admin_database_url = required_env("CADENZA_TWO_CELL_ADMIN_DATABASE_URL");
    let runtime_database_url = required_env("CADENZA_TWO_CELL_RUNTIME_DATABASE_URL");
    let convergence_database_url =
        required_env("CADENZA_TWO_CELL_CONVERGENCE_DATABASE_URL");
    let observation_database_url =
        required_env("CADENZA_TWO_CELL_OBSERVATION_DATABASE_URL");
    let issuer_database_url = required_env("CADENZA_TWO_CELL_ISSUER_DATABASE_URL");
    let ledger_database_url = required_env("CADENZA_TWO_CELL_LEDGER_DATABASE_URL");
    let authority_gateway_database_url =
        required_env("CADENZA_TWO_CELL_AUTHORITY_GATEWAY_DATABASE_URL");
    let reconciliation_database_url =
        required_env("CADENZA_TWO_CELL_RECONCILIATION_DATABASE_URL");
    let stem_recovery_database_url =
        required_env("CADENZA_TWO_CELL_STEM_RECOVERY_DATABASE_URL");
    let runtime_role = required_env("CADENZA_TWO_CELL_RUNTIME_ROLE");
    let runtime_password = required_env("CADENZA_TWO_CELL_RUNTIME_PASSWORD");
    let convergence_role = required_env("CADENZA_TWO_CELL_CONVERGENCE_ROLE");
    let convergence_password = required_env("CADENZA_TWO_CELL_CONVERGENCE_PASSWORD");
    let observation_role = required_env("CADENZA_TWO_CELL_OBSERVATION_ROLE");
    let observation_password = required_env("CADENZA_TWO_CELL_OBSERVATION_PASSWORD");
    let issuer_role = required_env("CADENZA_TWO_CELL_ISSUER_ROLE");
    let issuer_password = required_env("CADENZA_TWO_CELL_ISSUER_PASSWORD");
    let ledger_role = required_env("CADENZA_TWO_CELL_LEDGER_ROLE");
    let ledger_password = required_env("CADENZA_TWO_CELL_LEDGER_PASSWORD");
    let authority_gateway_role = required_env("CADENZA_TWO_CELL_AUTHORITY_GATEWAY_ROLE");
    let authority_gateway_password =
        required_env("CADENZA_TWO_CELL_AUTHORITY_GATEWAY_PASSWORD");
    let reconciliation_role = required_env("CADENZA_TWO_CELL_RECONCILIATION_ROLE");
    let reconciliation_password =
        required_env("CADENZA_TWO_CELL_RECONCILIATION_PASSWORD");
    let stem_recovery_role = required_env("CADENZA_TWO_CELL_STEM_RECOVERY_ROLE");
    let stem_recovery_password = required_env("CADENZA_TWO_CELL_STEM_RECOVERY_PASSWORD");
    let actor_databases = ActorDatabaseCredentials::from_runtime(
        &runtime_database_url,
        &runtime_role,
        &runtime_password,
    );
    let supply_provider_role = "cadenza_supply_provider_system_proof";
    let supply_provider_password =
        required_env("CADENZA_TWO_CELL_SUPPLY_PROVIDER_PASSWORD");
    let supply_lifecycle_role = "cadenza_supply_lifecycle_system_proof";
    let supply_lifecycle_password =
        required_env("CADENZA_TWO_CELL_SUPPLY_LIFECYCLE_PASSWORD");
    let supply_provider_database_url = runtime_database_url
        .replace(&runtime_role, supply_provider_role)
        .replace(&runtime_password, &supply_provider_password);
    let supply_lifecycle_database_url = runtime_database_url
        .replace(&runtime_role, supply_lifecycle_role)
        .replace(&runtime_password, &supply_lifecycle_password);

    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let temporary = ProofDirectory::new();
    clean_runtime_baseline();
    let components = runtime_components(&rootfs_staging);
    let rootfs_digest = LauncherPolicy::digest_rootfs(&rootfs_staging).unwrap();
    install_rootfs(&rootfs_staging, &rootfs_digest);
    let runsc_digest = digest_file(Path::new(RUNSC));
    let source_spec = SourceSpec::source(SOURCE_CHAMBER, &components);
    let target_spec = SourceSpec::target(TARGET_CHAMBER, &components);
    let audit_spec = SourceSpec::audit(AUDIT_CHAMBER, &components);
    let stem_spec = SourceSpec::stem(STEM_CHAMBER, &components);

    let control_a_transport =
        TransportMaterial::new("system-control-a", SOURCE_CELL, SOURCE_GENERATION);
    let control_b_transport =
        TransportMaterial::new("system-control-b", TARGET_CELL, TARGET_GENERATION);
    let demand_transport = TransportMaterial::new(
        "system-demand-c",
        SECOND_TARGET_CELL,
        "cell-generation.template.demand-c.1",
    );
    let control_a_signer = Ed25519CellSigner::from_seed(
        "keyref://cell/local/system-control-a/1/control",
        [31_u8; 32],
    );
    let control_b_signer = Ed25519CellSigner::from_seed(
        "keyref://cell/local/system-control-b/1/control",
        [32_u8; 32],
    );
    let demand_signer = Ed25519CellSigner::from_seed(
        "keyref://cell/local/system-demand-c/1/control",
        [33_u8; 32],
    );
    let control_a_evidence = EvidenceMaterial::new("system-control-a", [41_u8; 32]);
    let control_b_evidence = EvidenceMaterial::new("system-control-b", [42_u8; 32]);
    let demand_evidence = EvidenceMaterial::new("system-demand-c", [43_u8; 32]);
    let control_a_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let control_b_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let control_a_endpoint = control_a_listener.local_addr().unwrap().to_string();
    let control_b_endpoint = control_b_listener.local_addr().unwrap().to_string();
    let demand_endpoint = available_endpoint();

    let mut setup = authority_setup(
        &admin_database_url,
        &runtime_role,
        &runtime_password,
        &convergence_role,
        &convergence_password,
        &observation_role,
        &observation_password,
        &issuer_role,
        &issuer_password,
        &ledger_role,
        &ledger_password,
        &authority_gateway_role,
        &authority_gateway_password,
        &reconciliation_role,
        &reconciliation_password,
        &stem_recovery_role,
        &stem_recovery_password,
        &control_a_transport,
        &control_b_transport,
        &control_a_signer,
        &control_b_signer,
        &control_a_evidence,
        &control_b_evidence,
        &control_a_endpoint,
        &control_b_endpoint,
        &components,
        [&source_spec, &target_spec, &audit_spec, &stem_spec],
    );
    setup["target_cell"]["trust_profile"] = json!("trusted_control");
    setup["target_cell"]["slot_capacity"] = json!(4);
    setup["target_cell"]["capability_grants"] = json!([
        {"capability_key": "authority_access", "mode": "admin"},
        {"capability_key": "execution_evidence", "mode": "use"},
        {"capability_key": "execution_evidence_ledger", "mode": "use"},
        {"capability_key": "network_client", "mode": "use"},
        {"capability_key": "network_server", "mode": "use"},
        {"capability_key": "reconciliation_control", "mode": "use"}
    ]);
    let mut demand_cell = cell_setup(
        &demand_transport,
        demand_signer.public_key_ref(),
        &demand_evidence,
        &demand_endpoint,
    );
    demand_cell["slot_capacity"] = json!(2);
    setup["target_cells"] = json!([setup["target_cell"].clone(), demand_cell]);
    setup["supply_provider_role"] = json!(supply_provider_role);
    setup["supply_provider_password"] = json!(supply_provider_password);
    setup["supply_lifecycle_role"] = json!(supply_lifecycle_role);
    setup["supply_lifecycle_password"] = json!(supply_lifecycle_password);
    setup["placements"][2]
        .as_object_mut()
        .unwrap()
        .remove("assignment");
    setup["desired_states"][1]["allowed_cell_keys"] = json!([SOURCE_CELL, TARGET_CELL]);
    setup["desired_states"][2]["desired_replica_count"] = json!(0);
    setup["desired_states"][2]["allowed_cell_keys"] = json!([SECOND_TARGET_CELL]);

    let setup_input = temporary.path.join("system-closure-authority-input.json");
    let setup_output = temporary.path.join("system-closure-authority-output.json");
    write_json(&setup_input, &setup);
    let setup_script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/prepare_autonomous_cell_authority.mjs");
    let output = Command::new("node")
        .args([
            setup_script.as_os_str(),
            setup_input.as_os_str(),
            setup_output.as_os_str(),
        ])
        .current_dir(workspace)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "system closure authority setup failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let authority: AuthorityOutput = read_json(&setup_output);
    assert_standard_cell_authority_boundary(&admin_database_url, SECOND_TARGET_CELL);

    let original_launcher_config = fs::read(LAUNCHER_CONFIG).ok();
    let control_a_launcher_path = temporary.path.join("launcher-system-control-a.sock");
    write_launcher_config(&control_a_signer, CELL_UID, CELL_GID);
    let mut control_a_launcher = start_launcher(&control_a_launcher_path);
    wait_for_process(&mut control_a_launcher, "Control A launcher");
    let control_b_launcher_path = temporary.path.join("launcher-system-control-b.sock");
    write_launcher_config(&control_b_signer, CELL_UID, CELL_GID);
    let mut control_b_launcher = start_launcher(&control_b_launcher_path);
    wait_for_process(&mut control_b_launcher, "Control B launcher");
    let demand_launcher_path = temporary.path.join("launcher-system-demand-c.sock");
    write_launcher_config(&demand_signer, SUPPLY_UID, CELL_GID);
    let mut demand_launcher = start_launcher(&demand_launcher_path);
    wait_for_process(&mut demand_launcher, "Demand C launcher");

    let control_issuer_path =
        temporary.path.join("activation-issuer-system-control.sock");
    let mut control_issuer = start_activation_issuer(
        &control_issuer_path,
        &issuer_database_url,
        &authority,
        &temporary.path.join("issuer-system-control"),
        CELL_UID,
    );
    wait_for_process(&mut control_issuer, "control activation issuer");
    let supply_issuer_path = temporary.path.join("activation-issuer-system-supply.sock");
    let mut supply_issuer = start_activation_issuer(
        &supply_issuer_path,
        &issuer_database_url,
        &authority,
        &temporary.path.join("issuer-system-supply"),
        SUPPLY_UID,
    );
    wait_for_process(&mut supply_issuer, "supply activation issuer");

    let mut control_a = start_cell_host(HostLaunch {
        generation: generation(SOURCE_CELL, SOURCE_GENERATION),
        transport: &control_a_transport,
        peers: vec![&control_b_transport, &demand_transport],
        control_seed: [31_u8; 32],
        evidence_seed: control_a_evidence.seed,
        listener: control_a_listener,
        database_credential: &runtime_database_url,
        convergence_database_credential: &convergence_database_url,
        observation_database_credential: &observation_database_url,
        ledger_database_credential: &ledger_database_url,
        authority_gateway_database_credential: &authority_gateway_database_url,
        reconciliation_database_credential: &reconciliation_database_url,
        supply_lifecycle_database_credential: "disabled",
        stem_recovery_database_credential: &stem_recovery_database_url,
        actor_assignment_database_credential: &actor_databases.assignment,
        actor_hydration_database_credential: &actor_databases.hydration,
        actor_commit_database_credential: &actor_databases.commit,
        actor_outcome_database_credential: &actor_databases.outcome,
        maximum_frame_bytes: 16_777_216,
        capability_mounts: trusted_control_mounts(),
        root_public_key: &authority.root_public_key,
        runtime_components: &components,
        runsc_digest: &runsc_digest,
        rootfs_digest: &rootfs_digest,
        launcher_path: &control_a_launcher_path,
        issuer_path: &control_issuer_path,
        directory: &temporary.path.join("system-control-a-host"),
    });
    let mut control_b = start_cell_host(HostLaunch {
        generation: generation(TARGET_CELL, TARGET_GENERATION),
        transport: &control_b_transport,
        peers: vec![&control_a_transport, &demand_transport],
        control_seed: [32_u8; 32],
        evidence_seed: control_b_evidence.seed,
        listener: control_b_listener,
        database_credential: &runtime_database_url,
        convergence_database_credential: &convergence_database_url,
        observation_database_credential: &observation_database_url,
        ledger_database_credential: &ledger_database_url,
        authority_gateway_database_credential: &authority_gateway_database_url,
        reconciliation_database_credential: &reconciliation_database_url,
        supply_lifecycle_database_credential: "disabled",
        stem_recovery_database_credential: &stem_recovery_database_url,
        actor_assignment_database_credential: &actor_databases.assignment,
        actor_hydration_database_credential: &actor_databases.hydration,
        actor_commit_database_credential: &actor_databases.commit,
        actor_outcome_database_credential: &actor_databases.outcome,
        maximum_frame_bytes: 16_777_216,
        capability_mounts: trusted_control_mounts(),
        root_public_key: &authority.root_public_key,
        runtime_components: &components,
        runsc_digest: &runsc_digest,
        rootfs_digest: &rootfs_digest,
        launcher_path: &control_b_launcher_path,
        issuer_path: &control_issuer_path,
        directory: &temporary.path.join("system-control-b-host"),
    });
    control_a.ready();
    control_b.ready();
    wait_for_current_generation(&admin_database_url, SOURCE_CELL, SOURCE_GENERATION);
    wait_for_current_generation(&admin_database_url, TARGET_CELL, TARGET_GENERATION);
    acquire_initial_stem_lease(&admin_database_url, SOURCE_GENERATION);
    let initial_ready = wait_for_ready_members(
        &admin_database_url,
        3,
        &[&control_a.stderr_path, &control_b.stderr_path],
    );
    let initial_source_chamber = initial_ready[&(
        SOURCE_REPLICA.to_owned(),
        "slice.business.source.v1".to_owned(),
    )]
        .clone();

    let profile_root = temporary.path.join("system-cell-supply-profiles");
    fs::create_dir(&profile_root).unwrap();
    fs::set_permissions(&profile_root, fs::Permissions::from_mode(0o700)).unwrap();
    chown(&profile_root, Some(SUPPLY_UID), Some(CELL_GID)).unwrap();
    let demand_config = supply_host_config(
        SECOND_TARGET_CELL,
        &demand_transport,
        &[&control_a_transport, &control_b_transport],
        &authority.root_public_key,
        &components,
        &runsc_digest,
        &rootfs_digest,
    );
    let demand_profile_digest = provision_supply_profile(
        &profile_root,
        SUPPLY_PROFILE_TWO,
        SECOND_TARGET_CELL,
        &demand_config,
        &demand_transport,
        [33_u8; 32],
        demand_evidence.seed,
        &demand_endpoint,
        &demand_launcher_path,
        &supply_issuer_path,
        &runtime_database_url,
        &convergence_database_url,
        &observation_database_url,
        &ledger_database_url,
        &supply_lifecycle_database_url,
        &actor_databases,
    );
    let provider_seed = [72_u8; 32];
    register_supply_authority(
        &admin_database_url,
        &provider_public_key_digest(provider_seed),
        &[(
            SUPPLY_PROFILE_TWO,
            SECOND_TARGET_CELL,
            &demand_profile_digest,
        )],
    );
    let mut supply = start_cell_supply(
        &profile_root,
        &supply_provider_database_url,
        provider_seed,
        "provider-generation.local.cell-supply.system.0001",
        &temporary.path.join("system-supply-provider"),
    );
    wait_for_process(&mut supply, "system Cell supply provider");
    wait_for_supply_provider_generation(&admin_database_url, 1);

    replace_target_desired_state(
        &admin_database_url,
        2,
        1,
        [SECOND_TARGET_CELL],
        "system-initial-scale-up",
    );
    let first_demand_generation =
        wait_for_supply_cell_generations(&admin_database_url, &[SECOND_TARGET_CELL]);
    wait_for_ready_members(
        &admin_database_url,
        8,
        &[&control_a.stderr_path, &control_b.stderr_path],
    );
    wait_for_route_count(&runtime_database_url, "task", TARGET_TASK, 1);
    wait_for_applied_route_catalog(
        &admin_database_url,
        SOURCE_CELL,
        SOURCE_GENERATION,
        &[&control_a.stderr_path, &control_b.stderr_path],
    );
    let first_execution = control_a.delegate(
        "request.inquiry.system-closure.before-recovery",
        &initial_source_chamber,
        "task.internal.proxy-calculate-total",
    );
    assert_eq!(
        first_execution.outcome,
        DelegationOutcomeKind::Fulfilled,
        "{first_execution:?}"
    );
    assert_eq!(first_execution.result.unwrap()["total"], 42);
    wait_for_ledger_generation(
        &admin_database_url,
        SOURCE_GENERATION,
        &[&control_a.stderr_path, &control_b.stderr_path],
    );
    wait_for_ledger_generation(
        &admin_database_url,
        &first_demand_generation[SECOND_TARGET_CELL],
        &[&control_a.stderr_path, &control_b.stderr_path],
    );

    let mut role_outage = DatabaseRoleOutage::begin(
        &admin_database_url,
        [
            runtime_role.as_str(),
            convergence_role.as_str(),
            observation_role.as_str(),
            issuer_role.as_str(),
            ledger_role.as_str(),
            authority_gateway_role.as_str(),
            reconciliation_role.as_str(),
            stem_recovery_role.as_str(),
            supply_provider_role,
            supply_lifecycle_role,
        ],
    );
    thread::sleep(Duration::from_secs(6));
    assert_eq!(
        wait_for_supply_cell_generations(&admin_database_url, &[SECOND_TARGET_CELL]),
        first_demand_generation
    );
    role_outage.recover();
    wait_for_reconciliation_quiescence(&admin_database_url);

    let predecessor_mount = current_authority_mount(&admin_database_url);
    control_a.terminate();
    drop(control_a);
    wait_for_stem_recovery_owner(
        &admin_database_url,
        TARGET_CELL,
        TARGET_GENERATION,
        2,
        &[&control_b.stderr_path],
    );
    assert_stem_takeover_evidence(
        &admin_database_url,
        SOURCE_CELL,
        SOURCE_GENERATION,
        TARGET_CELL,
        TARGET_GENERATION,
        "owner_generation_unavailable",
    );
    assert_stale_authority_mount_rejected(
        &admin_database_url,
        &predecessor_mount,
        SECOND_TARGET_CELL,
    );
    let recovered_source_chamber = wait_for_ready_member_on_cell(
        &admin_database_url,
        SOURCE_REPLICA,
        "slice.business.source.v1",
        TARGET_CELL,
        &[&control_b.stderr_path],
    );

    let first_assignment_epoch =
        current_assignment_epoch(&admin_database_url, TARGET_REPLICA, SECOND_TARGET_CELL);
    replace_target_desired_state(
        &admin_database_url,
        3,
        0,
        [SECOND_TARGET_CELL],
        "system-post-recovery-scale-down",
    );
    wait_for_member_status(
        &admin_database_url,
        TARGET_REPLICA,
        "slice.business.target.v1",
        first_assignment_epoch,
        "stopped",
        &[&control_b.stderr_path],
    );
    wait_for_empty_route(&runtime_database_url, "task", TARGET_TASK, 1);
    wait_for_supply_profiles_dormant(&admin_database_url, &[SECOND_TARGET_CELL]);
    assert_supply_cells_stopped(&admin_database_url, &[SECOND_TARGET_CELL]);

    replace_target_desired_state(
        &admin_database_url,
        4,
        1,
        [SECOND_TARGET_CELL],
        "system-post-recovery-resupply",
    );
    let second_demand_generation = wait_for_replaced_supply_cell_generations(
        &admin_database_url,
        &[SECOND_TARGET_CELL],
        &first_demand_generation,
    );
    assert_ne!(
        first_demand_generation[SECOND_TARGET_CELL],
        second_demand_generation[SECOND_TARGET_CELL]
    );
    wait_for_ready_member_on_cell(
        &admin_database_url,
        TARGET_REPLICA,
        "slice.business.target.v1",
        SECOND_TARGET_CELL,
        &[&control_b.stderr_path],
    );
    wait_for_route_count(&runtime_database_url, "task", TARGET_TASK, 1);
    wait_for_applied_route_catalog(
        &admin_database_url,
        TARGET_CELL,
        TARGET_GENERATION,
        &[&control_b.stderr_path],
    );
    let second_execution = control_b.delegate(
        "request.inquiry.system-closure.after-recovery",
        &recovered_source_chamber,
        "task.internal.proxy-calculate-total",
    );
    assert_eq!(
        second_execution.outcome,
        DelegationOutcomeKind::Fulfilled,
        "{second_execution:?}"
    );
    assert_eq!(second_execution.result.unwrap()["total"], 42);
    wait_for_ledger_generation(
        &admin_database_url,
        TARGET_GENERATION,
        &[&control_b.stderr_path],
    );
    wait_for_ledger_generation(
        &admin_database_url,
        &second_demand_generation[SECOND_TARGET_CELL],
        &[&control_b.stderr_path],
    );

    let second_assignment_epoch =
        current_assignment_epoch(&admin_database_url, TARGET_REPLICA, SECOND_TARGET_CELL);
    replace_target_desired_state(
        &admin_database_url,
        5,
        0,
        [SECOND_TARGET_CELL],
        "system-final-drain",
    );
    wait_for_member_status(
        &admin_database_url,
        TARGET_REPLICA,
        "slice.business.target.v1",
        second_assignment_epoch,
        "stopped",
        &[&control_b.stderr_path],
    );
    wait_for_supply_profiles_dormant(&admin_database_url, &[SECOND_TARGET_CELL]);
    assert_supply_cells_stopped(&admin_database_url, &[SECOND_TARGET_CELL]);
    stop_child(&mut supply);
    control_b.stop();
    control_b.finish();
    assert_ledger_generation_event(
        &admin_database_url,
        SOURCE_GENERATION,
        "distribution.completed",
    );
    assert_ledger_generation_event(
        &admin_database_url,
        TARGET_GENERATION,
        "distribution.completed",
    );

    wait_for_launcher_cleanup();
    stop_child(&mut control_a_launcher);
    stop_child(&mut control_b_launcher);
    stop_child(&mut demand_launcher);
    stop_child(&mut control_issuer);
    stop_child(&mut supply_issuer);
    if let Some(config) = original_launcher_config {
        fs::write(LAUNCHER_CONFIG, config).unwrap();
    }
    assert_runtime_clean(
        &[control_a_endpoint, control_b_endpoint, demand_endpoint],
        &temporary.path,
    );
}

#[derive(Clone)]
struct SourceSpec {
    chamber_key: String,
    slice_key: String,
    object_key: String,
    version_key: String,
    lane: ChamberLane,
    trust_profile: String,
    execution_evidence_policy: Value,
    required_capabilities: Vec<Value>,
    artifact: ResolvedArtifact,
    support: RuntimeSupportManifest,
    responsibilities: Vec<Value>,
}

impl SourceSpec {
    fn source(chamber_key: &str, components: &RuntimeComponentDigests) -> Self {
        Self::new(
            chamber_key,
            "slice.business.source.v1",
            "object.slice.business.source",
            "version.slice.business.source.0001",
            ChamberLane::Business,
            vec![task(
                "task.emit-order-created",
                "async (context, emit) => { await emit('business.order.created', context); return context; }",
                RuntimeTaskWiring {
                    emitted_signals: vec![SIGNAL.to_owned()],
                    ..RuntimeTaskWiring::default()
                },
            )],
            vec![SignalForwarderDescriptor {
                signal_key: SIGNAL.to_owned(),
                forwarding_task_key: "task.internal.forward-order-created".to_owned(),
            }],
            vec![TargetProxyDescriptor {
                target_key: TARGET_TASK.to_owned(),
                proxy_task_key: "task.internal.proxy-calculate-total".to_owned(),
                intent_names: vec![],
            }],
            vec![json!({"kind": "task", "key": "task.emit-order-created"})],
            components,
        )
    }

    fn target(chamber_key: &str, components: &RuntimeComponentDigests) -> Self {
        Self::new(
            chamber_key,
            "slice.business.target.v1",
            "object.slice.business.target",
            "version.slice.business.target.0001",
            ChamberLane::Business,
            vec![task(
                TARGET_TASK,
                "(context) => ({ ...context, total: 42 })",
                RuntimeTaskWiring::default(),
            )],
            vec![],
            vec![],
            vec![json!({"kind": "task", "key": TARGET_TASK})],
            components,
        )
    }

    fn with_actor_proxy(mut self) -> Self {
        self.support.target_proxies.push(TargetProxyDescriptor {
            target_key: ACTOR_TASK.to_owned(),
            proxy_task_key: ACTOR_PROXY_TASK.to_owned(),
            intent_names: vec![],
        });
        self.support
            .target_proxies
            .sort_by(|left, right| left.target_key.cmp(&right.target_key));
        if self.support.support_slice_keys.is_empty() {
            self.support
                .support_slice_keys
                .push("slice.support.local-routing.v1".to_owned());
        }
        self
    }

    fn with_target_proxy(mut self, target_task_key: &str, proxy_task_key: &str) -> Self {
        self.support.target_proxies.push(TargetProxyDescriptor {
            target_key: target_task_key.to_owned(),
            proxy_task_key: proxy_task_key.to_owned(),
            intent_names: vec![],
        });
        self.support
            .target_proxies
            .sort_by(|left, right| left.target_key.cmp(&right.target_key));
        if self.support.support_slice_keys.is_empty() {
            self.support
                .support_slice_keys
                .push("slice.support.local-routing.v1".to_owned());
        }
        self
    }

    fn reference_order_pricing(
        chamber_key: &str,
        artifact_path: &Path,
        components: &RuntimeComponentDigests,
    ) -> Self {
        let bytes = fs::read(artifact_path).unwrap_or_else(|error| {
            panic!(
                "reference order-pricing artifact is unavailable at {}: {error}",
                artifact_path.display()
            )
        });
        let slice: RuntimeSlice = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            canonical_bytes(&serde_json::to_value(&slice).unwrap()).unwrap(),
            bytes,
            "reference order-pricing artifact must be canonical JSON"
        );
        assert_eq!(
            slice.slice_key, "slice.business.order-pricing.v1",
            "reference artifact slice identity drifted"
        );
        assert_eq!(
            slice.slice_version_key, "version.slice.business.order-pricing.0001",
            "reference artifact version identity drifted"
        );
        assert_eq!(
            slice.dependency_lock_digest, components.dependency_lock_digest,
            "reference artifact adapter lock drifted"
        );
        assert_eq!(
            slice.core_artifact_digest, components.core_artifact_digest,
            "reference artifact core digest drifted"
        );
        assert!(
            slice.tasks.iter().any(|task| task.key == REFERENCE_TASK),
            "reference artifact omitted its routed entry task"
        );
        Self {
            chamber_key: chamber_key.to_owned(),
            slice_key: slice.slice_key.clone(),
            object_key: "object.slice.business.order-pricing".to_owned(),
            version_key: slice.slice_version_key.clone(),
            lane: ChamberLane::Business,
            trust_profile: "pure".to_owned(),
            execution_evidence_policy: json!({
                "profile": "structural",
                "processing_eligible": true
            }),
            required_capabilities: vec![],
            artifact: ResolvedArtifact {
                reference: ArtifactReference {
                    artifact_key: "artifact.slice.business.order-pricing.0001".to_owned(),
                    artifact_digest: digest(&bytes),
                    handler_key: SOURCE_SLICE_HANDLER_KEY.to_owned(),
                },
                bytes,
                provenance_ref:
                    "reference-system://artifacts/distributed-order-pricing-v1".to_owned(),
            },
            support: RuntimeSupportManifest {
                implementation_digest: components.adapter_artifact_digest.clone(),
                support_slice_keys: vec![],
                signal_forwarders: vec![],
                target_proxies: vec![],
                capability_facades: vec![],
            },
            responsibilities: vec![json!({"kind": "task", "key": REFERENCE_TASK})],
        }
    }

    fn with_counter_actor(mut self) -> Self {
        let mut slice: RuntimeSlice =
            serde_json::from_slice(&self.artifact.bytes).unwrap();
        let mut actor_task = task(
            ACTOR_TASK,
            "({ state, setState }) => { const next = { count: Number(state.count ?? 0) + 1 }; setState(next); return next; }",
            RuntimeTaskWiring::default(),
        );
        actor_task.actor_binding = Some(RuntimeActorBinding {
            extension_id: "cadenza.actor.binding.v1".to_owned(),
            actor_key: ACTOR_OBJECT.to_owned(),
            access: RuntimeActorAccess::Write,
            role: RuntimeActorRole::User,
            interaction: RuntimeActorInteraction::LocalResidency,
        });
        slice.tasks.push(actor_task);
        slice.tasks.sort_by(|left, right| left.key.cmp(&right.key));
        slice.actors.push(RuntimeActorDefinition {
            key: ACTOR_OBJECT.to_owned(),
            version_key: "version.actor.business.counter.0001".to_owned(),
            definition: json!({
                "schema_version": 1,
                "actor_key": ACTOR_OBJECT,
                "name": "DistributedCounter",
                "description": "Definitive distributed actor lifecycle proof",
                "keying": {"default_key": "counter.definitive"},
                "state": {"durable": {"init_state": {"count": 0}}}
            }),
        });
        self.artifact.bytes =
            canonical_bytes(&serde_json::to_value(&slice).unwrap()).unwrap();
        self.artifact.reference.artifact_digest = digest(&self.artifact.bytes);
        self.responsibilities
            .push(json!({"kind": "task", "key": ACTOR_TASK}));
        self.responsibilities.sort_by(|left, right| {
            left["kind"]
                .as_str()
                .cmp(&right["kind"].as_str())
                .then_with(|| left["key"].as_str().cmp(&right["key"].as_str()))
        });
        self
    }

    fn audit(chamber_key: &str, components: &RuntimeComponentDigests) -> Self {
        Self::new(
            chamber_key,
            "slice.meta.audit.v1",
            "object.slice.meta.audit",
            "version.slice.meta.audit.0001",
            ChamberLane::MetaSupport,
            vec![task(
                "task.audit-order-created",
                "(context) => ({ ...context, audited: true })",
                RuntimeTaskWiring {
                    observed_signals: vec![SIGNAL.to_owned()],
                    ..RuntimeTaskWiring::default()
                },
            )],
            vec![],
            vec![],
            vec![json!({"kind": "signal", "key": SIGNAL})],
            components,
        )
    }

    fn stem(chamber_key: &str, components: &RuntimeComponentDigests) -> Self {
        let fixture: Value = serde_json::from_str(include_str!(
            "../contracts/fixtures/reconciliation-stem-v0.json"
        ))
        .unwrap();
        let assets = &fixture["assets"];
        let registration = &assets["registration"];
        let mut slice: RuntimeSlice =
            serde_json::from_value(assets["source_slice"].clone()).unwrap();
        slice.dependency_lock_digest = components.dependency_lock_digest.clone();
        slice.core_artifact_digest = components.core_artifact_digest.clone();
        let bytes = canonical_bytes(&serde_json::to_value(&slice).unwrap()).unwrap();
        let mut support: RuntimeSupportManifest =
            serde_json::from_value(assets["runtime_support"].clone()).unwrap();
        support.implementation_digest = components.adapter_artifact_digest.clone();
        Self {
            chamber_key: chamber_key.to_owned(),
            slice_key: slice.slice_key.clone(),
            object_key: registration["object_key"].as_str().unwrap().to_owned(),
            version_key: slice.slice_version_key.clone(),
            lane: ChamberLane::TrustedControl,
            trust_profile: "privileged".to_owned(),
            execution_evidence_policy: json!({
                "profile": "boundary",
                "processing_eligible": true
            }),
            required_capabilities: vec![json!({
                "capability_key": "reconciliation_control",
                "mode": "use"
            })],
            artifact: ResolvedArtifact {
                reference: ArtifactReference {
                    artifact_key: registration["artifact_key"]
                        .as_str()
                        .unwrap()
                        .to_owned(),
                    artifact_digest: digest(&bytes),
                    handler_key: SOURCE_SLICE_HANDLER_KEY.to_owned(),
                },
                bytes,
                provenance_ref: registration["artifact_provenance_ref"]
                    .as_str()
                    .unwrap()
                    .to_owned(),
            },
            support,
            responsibilities: registration["responsibilities"]
                .as_array()
                .unwrap()
                .clone(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn new(
        chamber_key: &str,
        slice_key: &str,
        object_key: &str,
        version_key: &str,
        lane: ChamberLane,
        tasks: Vec<RuntimeTaskDefinition>,
        signal_forwarders: Vec<SignalForwarderDescriptor>,
        target_proxies: Vec<TargetProxyDescriptor>,
        responsibilities: Vec<Value>,
        components: &RuntimeComponentDigests,
    ) -> Self {
        let slice = RuntimeSlice {
            slice_key: slice_key.to_owned(),
            slice_version_key: version_key.to_owned(),
            dependency_lock_digest: components.dependency_lock_digest.clone(),
            core_artifact_digest: components.core_artifact_digest.clone(),
            tasks,
            helpers: vec![],
            globals: vec![],
            intents: vec![],
            actors: vec![],
        };
        let bytes = canonical_bytes(&serde_json::to_value(slice).unwrap()).unwrap();
        let reference = ArtifactReference {
            artifact_key: format!("artifact.{slice_key}.0001"),
            artifact_digest: digest(&bytes),
            handler_key: SOURCE_SLICE_HANDLER_KEY.to_owned(),
        };
        Self {
            chamber_key: chamber_key.to_owned(),
            slice_key: slice_key.to_owned(),
            object_key: object_key.to_owned(),
            version_key: version_key.to_owned(),
            lane,
            trust_profile: "pure".to_owned(),
            execution_evidence_policy: json!({
                "profile": "structural",
                "processing_eligible": true
            }),
            required_capabilities: vec![],
            artifact: ResolvedArtifact {
                reference,
                bytes,
                provenance_ref: format!("provenance://{slice_key}/0001"),
            },
            support: RuntimeSupportManifest {
                implementation_digest: components.adapter_artifact_digest.clone(),
                support_slice_keys: (!signal_forwarders.is_empty()
                    || !target_proxies.is_empty())
                .then(|| "slice.support.local-routing.v1".to_owned())
                .into_iter()
                .collect(),
                signal_forwarders,
                target_proxies,
                capability_facades: vec![],
            },
            responsibilities,
        }
    }
}

struct TransportMaterial {
    cell_key: String,
    public_key_ref: String,
    certificate_der: Vec<u8>,
    private_key_der: Vec<u8>,
    key_digest: String,
}

struct EvidenceMaterial {
    seed: [u8; 32],
    public_key_ref: String,
    key_digest: String,
}

impl EvidenceMaterial {
    fn new(name: &str, seed: [u8; 32]) -> Self {
        let signer = Ed25519CellSigner::from_seed(
            format!("keyref://cell/local/{name}/1/evidence"),
            seed,
        );
        let resolution = signer.public_key_resolution();
        let spki = base64::engine::general_purpose::STANDARD
            .decode(resolution.public_key_spki_base64)
            .unwrap();
        Self {
            seed,
            public_key_ref: resolution.public_key_ref,
            key_digest: format!("sha256:{}", hex::encode(Sha256::digest(spki))),
        }
    }
}

impl TransportMaterial {
    fn new(name: &str, cell_key: &str, generation_key: &str) -> Self {
        let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let public_key = BootstrapKeyResolution {
            public_key_ref: format!("keyref://cell/local/{name}/1/transport"),
            algorithm: "ed25519".to_owned(),
            public_key_spki_base64: base64::engine::general_purpose::STANDARD
                .encode(key.subject_public_key_info()),
        };
        let certificate = CertificateParams::new(vec!["127.0.0.1".to_owned()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let certificate_der = certificate.der().to_vec();
        let private_key_der = key.serialize_der();
        let identity = CellTransportIdentity::from_pkcs8(
            generation(cell_key, generation_key),
            public_key.public_key_ref.clone(),
            certificate_der.clone(),
            private_key_der.clone(),
        )
        .unwrap();
        Self {
            cell_key: cell_key.to_owned(),
            public_key_ref: public_key.public_key_ref.clone(),
            certificate_der,
            private_key_der,
            key_digest: identity.transport_key_digest,
        }
    }

    fn for_generation(&self, _generation_key: &str) -> Self {
        Self {
            cell_key: self.cell_key.clone(),
            public_key_ref: self.public_key_ref.clone(),
            certificate_der: self.certificate_der.clone(),
            private_key_der: self.private_key_der.clone(),
            key_digest: self.key_digest.clone(),
        }
    }
}

#[derive(serde::Deserialize)]
struct AuthorityOutput {
    root_public_key: BootstrapKeyResolution,
    issuer_public_key: BootstrapKeyResolution,
    issuer_key_id: String,
    issuer_public_key_digest: String,
    issuer_private_key_pkcs8_base64: String,
}

struct AuthorityMountIdentity {
    capability_mount_key: String,
    cell_key: String,
    chamber_key: String,
    image_digest: String,
    image_epoch: u64,
    authority_revision: u64,
}

fn current_authority_mount(database_url: &str) -> AuthorityMountIdentity {
    let mut client = Client::connect(database_url, NoTls).unwrap();
    let row = client
        .query_one(
            "SELECT mount.capability_mount_key, mount.cell_key, mount.chamber_key,
                    mount.image_digest, mount.image_epoch,
                    environment.authority_revision
             FROM cadenza.activated_authority_mount mount
             JOIN cadenza.environment environment USING (environment_key)
             WHERE mount.environment_key = $1",
            &[&ENVIRONMENT],
        )
        .unwrap();
    AuthorityMountIdentity {
        capability_mount_key: row.get(0),
        cell_key: row.get(1),
        chamber_key: row.get(2),
        image_digest: row.get(3),
        image_epoch: row.get::<_, i64>(4) as u64,
        authority_revision: row.get::<_, i64>(5) as u64,
    }
}

fn assert_stale_authority_mount_rejected(
    database_url: &str,
    stale: &AuthorityMountIdentity,
    allowed_cell_key: &str,
) {
    assert_eq!(stale.cell_key, SOURCE_CELL);
    let invocation = json!({
        "contract": "cadenza.authority-gateway-invocation",
        "version": "0.1.0",
        "request_key": "request.reconciliation.stale-predecessor.system-closure",
        "idempotency_key": "idempotency.reconciliation.stale-predecessor.system-closure",
        "operation": "Reconciliation.ReplaceDesiredState",
        "environment_key": ENVIRONMENT,
        "capability_mount_key": stale.capability_mount_key,
        "capability_key": "authority_access",
        "capability_mode": "admin",
        "cell_key": stale.cell_key,
        "chamber_key": stale.chamber_key,
        "image_digest": stale.image_digest,
        "image_epoch": stale.image_epoch,
        "primitive_definition_key": "task.authority.reconciliation.stale-predecessor.system-closure",
        "primitive_version_key": "version.task.authority.reconciliation.stale-predecessor.system-closure.0001",
        "subject_object_key": "actor.distribution.proof.operator",
        "runtime_principal_object_key": "actor.distribution.proof.runtime",
        "authority_revision": stale.authority_revision,
        "deadline_unix_ms": unix_time_ms() + 60_000,
        "maximum_result_bytes": 1_048_576,
        "payload": {
            "contract": "cadenza.placement-desired-state",
            "version": "0.1.0",
            "environment_key": ENVIRONMENT,
            "unit_key": "unit.business.target",
            "desired_state_revision": 3,
            "desired_replica_count": 0,
            "minimum_replica_count": 0,
            "maximum_replica_count": 2,
            "automation_mode": "automatic",
            "allowed_cell_keys": [allowed_cell_key],
        },
    });
    let mut client = Client::connect(database_url, NoTls).unwrap();
    client
        .batch_execute("BEGIN; SET LOCAL ROLE cadenza_reconciliation_operator;")
        .unwrap();
    let rejection = client
        .query_one(
            "SELECT cadenza_reconciliation.replace_desired_state($1::jsonb)",
            &[&invocation],
        )
        .expect_err("stale predecessor authority mount mutated desired state");
    assert!(
        rejection.code().is_some(),
        "stale rejection lacked SQLSTATE"
    );
    client.batch_execute("ROLLBACK").unwrap();
    let current_revision = client
        .query_one(
            "SELECT max(desired_state_revision)
             FROM cadenza_reconciliation.desired_state_revision
             WHERE environment_key = $1 AND unit_key = 'unit.business.target'",
            &[&ENVIRONMENT],
        )
        .unwrap()
        .get::<_, Option<i64>>(0);
    assert_eq!(current_revision, Some(2));
}

fn assert_standard_cell_authority_boundary(database_url: &str, cell_key: &str) {
    let mut client = Client::connect(database_url, NoTls).unwrap();
    let trust_profile = client
        .query_one(
            "SELECT trust_profile FROM cadenza.cell_enrollment
             WHERE environment_key = $1 AND cell_key = $2",
            &[&ENVIRONMENT, &cell_key],
        )
        .unwrap()
        .get::<_, String>(0);
    assert_eq!(trust_profile, "standard");
    let forbidden_capabilities = [
        "authority_access",
        "reconciliation_control",
        "stem_recovery",
    ];
    let privileged_grants = client
        .query_one(
            "SELECT count(*)::bigint FROM cadenza.cell_capability_grant
             WHERE environment_key = $1 AND cell_key = $2
               AND capability_key = ANY($3)",
            &[&ENVIRONMENT, &cell_key, &forbidden_capabilities.as_slice()],
        )
        .unwrap()
        .get::<_, i64>(0);
    assert_eq!(privileged_grants, 0);
}

#[allow(clippy::too_many_arguments)]
fn authority_setup<'a>(
    admin_database_url: &str,
    runtime_role: &str,
    runtime_password: &str,
    convergence_role: &str,
    convergence_password: &str,
    observation_role: &str,
    observation_password: &str,
    issuer_role: &str,
    issuer_password: &str,
    ledger_role: &str,
    ledger_password: &str,
    authority_gateway_role: &str,
    authority_gateway_password: &str,
    reconciliation_role: &str,
    reconciliation_password: &str,
    stem_recovery_role: &str,
    stem_recovery_password: &str,
    source_transport: &TransportMaterial,
    target_transport: &TransportMaterial,
    source_signer: &Ed25519CellSigner,
    target_signer: &Ed25519CellSigner,
    source_evidence: &EvidenceMaterial,
    target_evidence: &EvidenceMaterial,
    source_endpoint: &str,
    target_endpoint: &str,
    components: &RuntimeComponentDigests,
    specs: impl IntoIterator<Item = &'a SourceSpec>,
) -> Value {
    let specs = specs.into_iter().collect::<Vec<_>>();
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let authority_artifact = fs::read(
        workspace.join("cadenza-environment/packages/authority-gateway/artifact/authority-gateway-v0.json"),
    )
    .unwrap();
    let authority_support = RuntimeSupportManifest {
        implementation_digest: components.adapter_artifact_digest.clone(),
        support_slice_keys: vec![],
        signal_forwarders: vec![],
        target_proxies: vec![],
        capability_facades: vec![],
    };
    let authority_support_value = serde_json::to_value(&authority_support).unwrap();
    let authority_support_bytes = canonical_bytes(&authority_support_value).unwrap();
    let source_spec = specs
        .iter()
        .find(|spec| spec.chamber_key == SOURCE_CHAMBER)
        .unwrap();
    let target_spec = specs
        .iter()
        .find(|spec| spec.chamber_key == TARGET_CHAMBER)
        .unwrap();
    let audit_spec = specs
        .iter()
        .find(|spec| spec.chamber_key == AUDIT_CHAMBER)
        .unwrap();
    let reference_spec = specs
        .iter()
        .find(|spec| spec.chamber_key == REFERENCE_CHAMBER);
    let stem_spec = specs
        .iter()
        .find(|spec| spec.chamber_key == STEM_CHAMBER)
        .unwrap();
    let target_has_actor = target_spec
        .responsibilities
        .iter()
        .any(|item| item["kind"] == "task" && item["key"] == ACTOR_TASK);
    let mut target_members = vec![
        json!({"slice_key": target_spec.slice_key, "role": "primary"}),
        json!({"slice_key": audit_spec.slice_key, "role": "support"}),
    ];
    if let Some(reference_spec) = reference_spec {
        target_members.push(json!({
            "slice_key": reference_spec.slice_key,
            "role": "support"
        }));
    }
    json!({
        "admin_database_url": admin_database_url,
        "environment_key": ENVIRONMENT,
        "root_public_key_ref": "keyref://bootstrap/environment.local.primary/root/1",
        "runtime_role": runtime_role,
        "runtime_password": runtime_password,
        "convergence_role": convergence_role,
        "convergence_password": convergence_password,
        "observation_role": observation_role,
        "observation_password": observation_password,
        "issuer_role": issuer_role,
        "issuer_password": issuer_password,
        "ledger_role": ledger_role,
        "ledger_password": ledger_password,
        "authority_gateway_role": authority_gateway_role,
        "authority_gateway_password": authority_gateway_password,
        "reconciliation_role": reconciliation_role,
        "reconciliation_password": reconciliation_password,
        "stem_recovery_role": stem_recovery_role,
        "stem_recovery_password": stem_recovery_password,
        "actor_assignment_role": ACTOR_ASSIGNMENT_ROLE,
        "actor_assignment_password": required_env(
            "CADENZA_TWO_CELL_ACTOR_ASSIGNMENT_PASSWORD"
        ),
        "actor_hydration_role": ACTOR_HYDRATION_ROLE,
        "actor_hydration_password": required_env(
            "CADENZA_TWO_CELL_ACTOR_HYDRATION_PASSWORD"
        ),
        "actor_commit_role": ACTOR_COMMIT_ROLE,
        "actor_commit_password": required_env(
            "CADENZA_TWO_CELL_ACTOR_COMMIT_PASSWORD"
        ),
        "actor_outcome_role": ACTOR_OUTCOME_ROLE,
        "actor_outcome_password": required_env(
            "CADENZA_TWO_CELL_ACTOR_OUTCOME_PASSWORD"
        ),
        "authority_mount_key": "mount.authority.two-cell.1",
        "authority_chamber_key": "chamber.authority.two-cell.1",
        "authority_image_digest": digest(b"authority.two-cell.image"),
        "authority_support": {
            "artifact_digest": digest(&authority_artifact),
            "artifact_canonical_base64": base64::engine::general_purpose::STANDARD
                .encode(authority_artifact),
            "runtime_support_digest": runtime_support_digest(&authority_support).unwrap(),
            "runtime_support": authority_support_value,
            "runtime_support_canonical_base64": base64::engine::general_purpose::STANDARD
                .encode(authority_support_bytes),
        },
        "subject_key": "actor.distribution.proof.operator",
        "principal_key": "actor.distribution.proof.runtime",
        "runtime_components": {
            "core_artifact_digest": components.core_artifact_digest,
            "adapter_artifact_digest": components.adapter_artifact_digest,
            "dependency_lock_digest": components.dependency_lock_digest,
        },
        "source_cell": cell_setup(
            source_transport,
            source_signer.public_key_ref(),
            source_evidence,
            source_endpoint,
        ),
        "target_cell": cell_setup(
            target_transport,
            target_signer.public_key_ref(),
            target_evidence,
            target_endpoint,
        ),
        "sources": specs.iter().map(|spec| json!({
            "slice_key": spec.slice_key,
            "object_key": spec.object_key,
            "version_key": spec.version_key,
            "lane": lane_name(&spec.lane),
            "trust_profile": spec.trust_profile,
            "execution_evidence_policy": spec.execution_evidence_policy,
            "required_capabilities": spec.required_capabilities,
            "artifact_key": spec.artifact.reference.artifact_key,
            "artifact_digest": spec.artifact.reference.artifact_digest,
            "artifact_handler_key": spec.artifact.reference.handler_key,
            "artifact_provenance_ref": spec.artifact.provenance_ref,
            "artifact_canonical_base64": base64::engine::general_purpose::STANDARD
                .encode(&spec.artifact.bytes),
            "runtime_support_digest": runtime_support_digest(&spec.support).unwrap(),
            "runtime_support": spec.support,
            "responsibilities": spec.responsibilities,
        })).collect::<Vec<_>>(),
        "actor_objects": if target_has_actor {
            vec![json!({
                "object_key": ACTOR_OBJECT,
                "display_name": "Distributed counter",
            })]
        } else {
            Vec::new()
        },
        "actor_placements": if target_has_actor {
            vec![json!({
                "contract": "cadenza.actor-placement-registration",
                "version": "1.0.0",
                "request_key": "request.actor-placement.business-counter.0001",
                "environment_key": ENVIRONMENT,
                "actor_object_key": ACTOR_OBJECT,
                "placement_unit_key": "unit.business.target",
                "unit_definition_revision": 1,
                "source_slice_key": target_spec.slice_key,
            })]
        } else {
            Vec::new()
        },
        "placements": [
            {
                "unit": {
                    "unit_key": "unit.meta.reconciliation-stem.v0",
                    "definition_revision": 1,
                    "mode": "singleton",
                    "system_owned": false,
                    "slot_cost": 2,
                    "members": [
                        {"slice_key": stem_spec.slice_key, "role": "primary"},
                        {"slice_key": "slice.authority-access.v0", "role": "support"},
                    ],
                },
                "replica": {
                    "replica_key": STEM_REPLICA,
                    "unit_key": "unit.meta.reconciliation-stem.v0",
                    "unit_definition_revision": 1,
                    "system_cell_key": null,
                },
                "assignment": {
                    "replica_key": STEM_REPLICA,
                    "unit_key": "unit.meta.reconciliation-stem.v0",
                    "unit_definition_revision": 1,
                    "assigned_cell_key": SOURCE_CELL,
                    "assignment_epoch": 1,
                    "state": "assigned",
                },
            },
            {
                "unit": {
                    "unit_key": "unit.business.source",
                    "definition_revision": 1,
                    "mode": "singleton",
                    "system_owned": false,
                    "slot_cost": 1,
                    "members": [{"slice_key": source_spec.slice_key, "role": "primary"}],
                },
                "replica": {
                    "replica_key": SOURCE_REPLICA,
                    "unit_key": "unit.business.source",
                    "unit_definition_revision": 1,
                    "system_cell_key": null,
                },
                "assignment": {
                    "replica_key": SOURCE_REPLICA,
                    "unit_key": "unit.business.source",
                    "unit_definition_revision": 1,
                    "assigned_cell_key": SOURCE_CELL,
                    "assignment_epoch": 1,
                    "state": "assigned",
                },
            },
            {
                "unit": {
                    "unit_key": "unit.business.target",
                    "definition_revision": 1,
                    "mode": "replicated",
                    "system_owned": false,
                    "slot_cost": 1,
                    "members": target_members,
                },
                "replica": {
                    "replica_key": TARGET_REPLICA,
                    "unit_key": "unit.business.target",
                    "unit_definition_revision": 1,
                    "system_cell_key": null,
                },
                "assignment": {
                    "replica_key": TARGET_REPLICA,
                    "unit_key": "unit.business.target",
                    "unit_definition_revision": 1,
                    "assigned_cell_key": TARGET_CELL,
                    "assignment_epoch": 1,
                    "state": "assigned",
                },
            },
        ],
        "desired_states": [
            desired_state::<0>("unit.meta.reconciliation-stem.v0", 1, 1, 1, []),
            desired_state("unit.business.source", 1, 1, 1, [SOURCE_CELL]),
            desired_state("unit.business.target", 1, 0, 2, [SOURCE_CELL, TARGET_CELL]),
        ],
    })
}

fn desired_state<const N: usize>(
    unit_key: &str,
    desired: u64,
    minimum: u64,
    maximum: u64,
    allowed_cells: [&str; N],
) -> Value {
    let allowed_cells = allowed_cells.into_iter().collect::<Vec<_>>();
    json!({
        "contract": "cadenza.placement-desired-state",
        "version": "0.1.0",
        "environment_key": ENVIRONMENT,
        "unit_key": unit_key,
        "desired_state_revision": 1,
        "desired_replica_count": desired,
        "minimum_replica_count": minimum,
        "maximum_replica_count": maximum,
        "automation_mode": "automatic",
        "allowed_cell_keys": allowed_cells,
    })
}

fn cell_setup(
    transport: &TransportMaterial,
    cell_public_key_ref: &str,
    evidence: &EvidenceMaterial,
    endpoint: &str,
) -> Value {
    json!({
        "cell_key": transport.cell_key,
        "cell_public_key_ref": cell_public_key_ref,
        "transport_public_key_ref": transport.public_key_ref,
        "transport_key_digest": transport.key_digest,
        "evidence_public_key_ref": evidence.public_key_ref,
        "evidence_key_digest": evidence.key_digest,
        "internal_endpoint": endpoint,
    })
}

struct HostLaunch<'a> {
    generation: CellGenerationIdentity,
    transport: &'a TransportMaterial,
    peers: Vec<&'a TransportMaterial>,
    control_seed: [u8; 32],
    evidence_seed: [u8; 32],
    listener: TcpListener,
    database_credential: &'a str,
    convergence_database_credential: &'a str,
    observation_database_credential: &'a str,
    ledger_database_credential: &'a str,
    authority_gateway_database_credential: &'a str,
    reconciliation_database_credential: &'a str,
    supply_lifecycle_database_credential: &'a str,
    stem_recovery_database_credential: &'a str,
    actor_assignment_database_credential: &'a str,
    actor_hydration_database_credential: &'a str,
    actor_commit_database_credential: &'a str,
    actor_outcome_database_credential: &'a str,
    maximum_frame_bytes: u64,
    capability_mounts: Vec<CapabilityMount>,
    root_public_key: &'a BootstrapKeyResolution,
    runtime_components: &'a RuntimeComponentDigests,
    runsc_digest: &'a str,
    rootfs_digest: &'a str,
    launcher_path: &'a Path,
    issuer_path: &'a Path,
    directory: &'a Path,
}

struct ActorDatabaseCredentials {
    assignment: String,
    hydration: String,
    commit: String,
    outcome: String,
}

impl ActorDatabaseCredentials {
    fn from_runtime(
        runtime_url: &str,
        runtime_role: &str,
        runtime_password: &str,
    ) -> Self {
        let credential = |role: &str, password: &str| {
            runtime_url
                .replace(runtime_role, role)
                .replace(runtime_password, password)
        };
        Self {
            assignment: credential(
                ACTOR_ASSIGNMENT_ROLE,
                &required_env("CADENZA_TWO_CELL_ACTOR_ASSIGNMENT_PASSWORD"),
            ),
            hydration: credential(
                ACTOR_HYDRATION_ROLE,
                &required_env("CADENZA_TWO_CELL_ACTOR_HYDRATION_PASSWORD"),
            ),
            commit: credential(
                ACTOR_COMMIT_ROLE,
                &required_env("CADENZA_TWO_CELL_ACTOR_COMMIT_PASSWORD"),
            ),
            outcome: credential(
                ACTOR_OUTCOME_ROLE,
                &required_env("CADENZA_TWO_CELL_ACTOR_OUTCOME_PASSWORD"),
            ),
        }
    }
}

struct RunningHost {
    generation_key: String,
    control: UnixStream,
    child: Child,
    journal_directory: PathBuf,
    stderr_path: PathBuf,
}

impl Drop for RunningHost {
    fn drop(&mut self) {
        stop_child_quietly(&mut self.child);
    }
}

impl RunningHost {
    fn ready(&mut self) {
        let status = match try_read_frame(&mut self.control) {
            Ok(status) => status,
            Err(error) => {
                let status = self.child.wait().unwrap();
                let stderr = fs::read_to_string(&self.stderr_path).unwrap();
                panic!("cell host exited before readiness ({status}, {error}): {stderr}");
            }
        };
        match status {
            CellHostStatus::Ready {
                cell_generation_key,
                ..
            } => {
                assert_eq!(cell_generation_key, self.generation_key);
            }
            status => panic!("host did not become ready: {status:?}"),
        }
    }

    fn delegate(
        &mut self,
        request_key: &str,
        chamber_key: &str,
        task_key: &str,
    ) -> cadenza_chamber::DelegationOutcome {
        self.delegate_with_context(
            request_key,
            chamber_key,
            task_key,
            json!({"order_id": 7}),
        )
    }

    fn delegate_with_context(
        &mut self,
        request_key: &str,
        chamber_key: &str,
        task_key: &str,
        context: Value,
    ) -> cadenza_chamber::DelegationOutcome {
        self.send(CellHostControl::Delegate {
            contract: HOST_CONTROL_CONTRACT.to_owned(),
            version: HOST_VERSION.to_owned(),
            request_key: request_key.to_owned(),
            cell_generation_key: self.generation_key.clone(),
            chamber_key: chamber_key.to_owned(),
            request: Box::new(DelegationRequest {
                ingress_key: request_key.to_owned(),
                task_key: task_key.to_owned(),
                context,
                initiating_subject: "subject.two-cell.proof".to_owned(),
                runtime_principal: "principal.two-cell.proof".to_owned(),
                trace_key: "trace.10000000-0000-4000-8000-000000000001".to_owned(),
                creates_trace: true,
                source_graph_execution_key: None,
                source_effect_key: None,
                source_inquiry_key: None,
                distribution_execution_key: None,
                transport_attempt_key: None,
                idempotency_key: format!("idempotency.{request_key}"),
                deadline_unix_ms: unix_time_ms() + 20_000,
                maximum_result_bytes: 1_048_576,
            }),
        });
        match read_frame(&mut self.control) {
            CellHostStatus::DelegationCompleted { outcome, .. } => outcome,
            status => panic!("host delegation failed: {status:?}"),
        }
    }

    fn stop(&mut self) {
        self.send(CellHostControl::Stop {
            contract: HOST_CONTROL_CONTRACT.to_owned(),
            version: HOST_VERSION.to_owned(),
            cell_generation_key: self.generation_key.clone(),
            supply_directive: None,
        });
        assert!(matches!(
            read_frame(&mut self.control),
            CellHostStatus::Stopped { .. }
        ));
    }

    fn terminate(&mut self) {
        stop_child(&mut self.child);
    }

    fn finish(mut self) -> PathBuf {
        let status = self.child.wait().unwrap();
        let stderr = fs::read_to_string(&self.stderr_path).unwrap();
        assert!(status.success(), "cell host failed: {stderr}");
        self.journal_directory.clone()
    }

    fn send(&mut self, command: CellHostControl) {
        write_frame(&mut self.control, &command);
    }
}

fn start_cell_host(launch: HostLaunch<'_>) -> RunningHost {
    fs::create_dir_all(launch.directory).unwrap();
    let stderr_path = launch.directory.join("cell-host.stderr");
    let stderr = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&stderr_path)
        .unwrap();
    let journal_directory = launch.directory.join("evidence-journal");
    fs::create_dir(&journal_directory).unwrap();
    fs::set_permissions(&journal_directory, fs::Permissions::from_mode(0o700)).unwrap();
    chown(&journal_directory, Some(CELL_UID), Some(CELL_GID)).unwrap();
    let config = CellHostConfig {
        contract: "cadenza.cell-host-config".to_owned(),
        version: HOST_VERSION.to_owned(),
        generation: launch.generation.clone(),
        transport_public_key_ref: launch.transport.public_key_ref.clone(),
        peers: launch
            .peers
            .iter()
            .map(|peer| CellHostPeerConfig {
                cell_key: peer.cell_key.clone(),
                transport_public_key_ref: peer.public_key_ref.clone(),
                certificate_der_base64: base64::engine::general_purpose::STANDARD
                    .encode(&peer.certificate_der),
            })
            .collect(),
        convergence: CellHostConvergenceConfig {
            root_public_key: launch.root_public_key.clone(),
            runtime_components: launch.runtime_components.clone(),
            containment: CellHostRuntimeContainment {
                runsc_digest: launch.runsc_digest.to_owned(),
                runsc_platform: "systrap".to_owned(),
                rootfs_digest: launch.rootfs_digest.to_owned(),
                limits: ContainmentLimits {
                    memory_limit_bytes: 268_435_456,
                    cpu_quota_micros: 100_000,
                    pids_limit: 128,
                    maximum_stderr_bytes: 65_536,
                    maximum_frame_bytes: launch.maximum_frame_bytes,
                },
                maximum_lifetime_ms: MAXIMUM_CHAMBER_CONTAINMENT_LIFETIME_MS,
            },
            capability_mounts: launch.capability_mounts.clone(),
        },
    };
    let files = [
        descriptor_file(launch.directory, "config.json", &canonical(&config)),
        descriptor_file(
            launch.directory,
            "certificate.der",
            &launch.transport.certificate_der,
        ),
        descriptor_file(
            launch.directory,
            "transport-key.der",
            &launch.transport.private_key_der,
        ),
        descriptor_file(
            launch.directory,
            "database.txt",
            launch.database_credential.as_bytes(),
        ),
        descriptor_file(
            launch.directory,
            "convergence-database.txt",
            launch.convergence_database_credential.as_bytes(),
        ),
        descriptor_file(
            launch.directory,
            "observation-database.txt",
            launch.observation_database_credential.as_bytes(),
        ),
        descriptor_file(
            launch.directory,
            "ledger-database.txt",
            launch.ledger_database_credential.as_bytes(),
        ),
        descriptor_file(
            launch.directory,
            "authority-gateway-database.txt",
            launch.authority_gateway_database_credential.as_bytes(),
        ),
        descriptor_file(
            launch.directory,
            "reconciliation-database.txt",
            launch.reconciliation_database_credential.as_bytes(),
        ),
        descriptor_file(
            launch.directory,
            "supply-lifecycle-database.txt",
            launch.supply_lifecycle_database_credential.as_bytes(),
        ),
        descriptor_file(
            launch.directory,
            "stem-recovery-database.txt",
            launch.stem_recovery_database_credential.as_bytes(),
        ),
        descriptor_file(
            launch.directory,
            "actor-assignment-database.txt",
            launch.actor_assignment_database_credential.as_bytes(),
        ),
        descriptor_file(
            launch.directory,
            "actor-hydration-database.txt",
            launch.actor_hydration_database_credential.as_bytes(),
        ),
        descriptor_file(
            launch.directory,
            "actor-commit-database.txt",
            launch.actor_commit_database_credential.as_bytes(),
        ),
        descriptor_file(
            launch.directory,
            "actor-outcome-database.txt",
            launch.actor_outcome_database_credential.as_bytes(),
        ),
        descriptor_file(launch.directory, "evidence-seed.bin", &launch.evidence_seed),
        descriptor_file(launch.directory, "control-seed.bin", &launch.control_seed),
    ];
    let journal = File::open(&journal_directory).unwrap();
    let (control_parent, control_child) = UnixStream::pair().unwrap();
    let descriptor_bindings = [
        (duplicate_fd(files[0].as_raw_fd()), 3),
        (duplicate_fd(files[1].as_raw_fd()), 4),
        (duplicate_fd(files[2].as_raw_fd()), 5),
        (duplicate_fd(files[3].as_raw_fd()), 6),
        (duplicate_fd(files[4].as_raw_fd()), 7),
        (duplicate_fd(files[5].as_raw_fd()), 8),
        (duplicate_fd(launch.listener.as_raw_fd()), 9),
        (duplicate_fd(control_child.as_raw_fd()), 10),
        (duplicate_fd(journal.as_raw_fd()), 11),
        (duplicate_fd(files[15].as_raw_fd()), 12),
        (duplicate_fd(files[16].as_raw_fd()), 13),
        (duplicate_fd(files[6].as_raw_fd()), 15),
        (duplicate_fd(files[7].as_raw_fd()), 17),
        (duplicate_fd(files[8].as_raw_fd()), 18),
        (duplicate_fd(files[9].as_raw_fd()), 19),
        (duplicate_fd(files[10].as_raw_fd()), 20),
        (duplicate_fd(files[11].as_raw_fd()), 21),
        (duplicate_fd(files[12].as_raw_fd()), 22),
        (duplicate_fd(files[13].as_raw_fd()), 23),
        (duplicate_fd(files[14].as_raw_fd()), 24),
    ];
    let raw_descriptor_bindings = descriptor_bindings
        .each_ref()
        .map(|(source, target)| (source.as_raw_fd(), *target));
    let launcher_address = unix_address(launch.launcher_path);
    let issuer_address = unix_address(launch.issuer_path);
    let mut command = Command::new(cargo_binary(
        option_env!("CARGO_BIN_EXE_cadenza-cell"),
        "cadenza-cell",
    ));
    command
        .args([
            "serve",
            "--config-fd",
            "3",
            "--certificate-fd",
            "4",
            "--transport-key-fd",
            "5",
            "--database-credential-fd",
            "6",
            "--convergence-database-credential-fd",
            "7",
            "--observation-database-credential-fd",
            "8",
            "--listener-fd",
            "9",
            "--control-fd",
            "10",
            "--journal-directory-fd",
            "11",
            "--evidence-signing-key-fd",
            "12",
            "--control-signing-key-fd",
            "13",
            "--launcher-fd",
            "14",
            "--ledger-database-credential-fd",
            "15",
            "--activation-issuer-fd",
            "16",
            "--authority-gateway-database-credential-fd",
            "17",
            "--reconciliation-database-credential-fd",
            "18",
            "--supply-lifecycle-database-credential-fd",
            "19",
            "--stem-recovery-database-credential-fd",
            "20",
            "--actor-assignment-database-credential-fd",
            "21",
            "--actor-hydration-database-credential-fd",
            "22",
            "--actor-commit-database-credential-fd",
            "23",
            "--actor-outcome-database-credential-fd",
            "24",
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr));
    unsafe {
        command.pre_exec(move || {
            if libc::setgroups(0, std::ptr::null()) != 0
                || libc::setgid(CELL_GID) != 0
                || libc::setuid(CELL_UID) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            for (source, target) in raw_descriptor_bindings {
                if libc::dup2(source, target) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            let launcher =
                libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0);
            if launcher < 0
                || libc::connect(
                    launcher,
                    (&launcher_address.0 as *const libc::sockaddr_un).cast(),
                    launcher_address.1,
                ) != 0
                || libc::dup2(launcher, 14) < 0
            {
                return Err(std::io::Error::last_os_error());
            }
            if launcher != 14 {
                libc::close(launcher);
            }
            let issuer =
                libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
            if issuer < 0
                || libc::connect(
                    issuer,
                    (&issuer_address.0 as *const libc::sockaddr_un).cast(),
                    issuer_address.1,
                ) != 0
                || libc::dup2(issuer, 16) < 0
            {
                return Err(std::io::Error::last_os_error());
            }
            if issuer != 16 {
                libc::close(issuer);
            }
            Ok(())
        });
    }
    let child = command.spawn().unwrap();
    drop(descriptor_bindings);
    drop(files);
    drop(journal);
    drop(control_child);
    drop(launch.listener);
    RunningHost {
        generation_key: launch.generation.cell_generation_key,
        control: control_parent,
        child,
        journal_directory,
        stderr_path,
    }
}

fn trusted_control_mounts() -> Vec<CapabilityMount> {
    let mut mounts = vec![
        CapabilityMount {
            capability_key: "authority_access".to_owned(),
            mode: "admin".to_owned(),
            mount_ref: "mount.authority.two-cell.1".to_owned(),
        },
        CapabilityMount {
            capability_key: "reconciliation_control".to_owned(),
            mode: "use".to_owned(),
            mount_ref: "cell-provider://reconciliation-control".to_owned(),
        },
    ];
    mounts.extend(evidence_processor_mounts());
    mounts
}

fn evidence_processor_mounts() -> Vec<CapabilityMount> {
    vec![
        CapabilityMount {
            capability_key: "execution_evidence".to_owned(),
            mode: "use".to_owned(),
            mount_ref: "cell-provider://execution-evidence".to_owned(),
        },
        CapabilityMount {
            capability_key: "execution_evidence_ledger".to_owned(),
            mode: "use".to_owned(),
            mount_ref: "cell-provider://execution-evidence-ledger".to_owned(),
        },
    ]
}

fn supply_host_config(
    cell_key: &str,
    transport: &TransportMaterial,
    peer_transports: &[&TransportMaterial],
    root_public_key: &BootstrapKeyResolution,
    components: &RuntimeComponentDigests,
    runsc_digest: &str,
    rootfs_digest: &str,
) -> CellHostConfig {
    CellHostConfig {
        contract: "cadenza.cell-host-config".to_owned(),
        version: HOST_VERSION.to_owned(),
        generation: generation(cell_key, "cell-generation.template"),
        transport_public_key_ref: transport.public_key_ref.clone(),
        peers: peer_transports
            .iter()
            .map(|peer| CellHostPeerConfig {
                cell_key: peer.cell_key.clone(),
                transport_public_key_ref: peer.public_key_ref.clone(),
                certificate_der_base64: base64::engine::general_purpose::STANDARD
                    .encode(&peer.certificate_der),
            })
            .collect(),
        convergence: CellHostConvergenceConfig {
            root_public_key: root_public_key.clone(),
            runtime_components: components.clone(),
            containment: CellHostRuntimeContainment {
                runsc_digest: runsc_digest.to_owned(),
                runsc_platform: "systrap".to_owned(),
                rootfs_digest: rootfs_digest.to_owned(),
                limits: ContainmentLimits {
                    memory_limit_bytes: 268_435_456,
                    cpu_quota_micros: 100_000,
                    pids_limit: 128,
                    maximum_stderr_bytes: 65_536,
                    maximum_frame_bytes: 1_048_576,
                },
                maximum_lifetime_ms: MAXIMUM_CHAMBER_CONTAINMENT_LIFETIME_MS,
            },
            capability_mounts: evidence_processor_mounts(),
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn provision_supply_profile(
    root: &Path,
    profile_key: &str,
    cell_key: &str,
    host_config: &CellHostConfig,
    transport: &TransportMaterial,
    control_seed: [u8; 32],
    evidence_seed: [u8; 32],
    listener_address: &str,
    launcher_path: &Path,
    issuer_path: &Path,
    runtime_database_url: &str,
    convergence_database_url: &str,
    observation_database_url: &str,
    ledger_database_url: &str,
    supply_lifecycle_database_url: &str,
    actor_databases: &ActorDatabaseCredentials,
) -> String {
    let profile = root.join(profile_key);
    fs::create_dir(&profile).unwrap();
    fs::set_permissions(&profile, fs::Permissions::from_mode(0o700)).unwrap();
    chown(&profile, Some(SUPPLY_UID), Some(CELL_GID)).unwrap();
    let journal_root = profile.join("journal-root");
    fs::create_dir(&journal_root).unwrap();
    fs::set_permissions(&journal_root, fs::Permissions::from_mode(0o700)).unwrap();
    chown(&journal_root, Some(SUPPLY_UID), Some(CELL_GID)).unwrap();

    let executable = stripped_cell_executable(&profile);
    let contents = BTreeMap::from([
        (
            "activation-issuer-address",
            issuer_path.to_string_lossy().as_bytes().to_vec(),
        ),
        (
            "actor-assignment-database-credential",
            actor_databases.assignment.as_bytes().to_vec(),
        ),
        (
            "actor-commit-database-credential",
            actor_databases.commit.as_bytes().to_vec(),
        ),
        (
            "actor-hydration-database-credential",
            actor_databases.hydration.as_bytes().to_vec(),
        ),
        (
            "actor-outcome-database-credential",
            actor_databases.outcome.as_bytes().to_vec(),
        ),
        (
            "authority-gateway-database-credential",
            b"disabled".to_vec(),
        ),
        ("cadenza-cell", executable),
        ("certificate", transport.certificate_der.clone()),
        ("control-signing-key", control_seed.to_vec()),
        (
            "convergence-database-credential",
            convergence_database_url.as_bytes().to_vec(),
        ),
        (
            "database-credential",
            runtime_database_url.as_bytes().to_vec(),
        ),
        ("evidence-signing-key", evidence_seed.to_vec()),
        ("host-config-template", canonical(host_config)),
        (
            "launcher-address",
            launcher_path.to_string_lossy().as_bytes().to_vec(),
        ),
        (
            "ledger-database-credential",
            ledger_database_url.as_bytes().to_vec(),
        ),
        ("listener-address", listener_address.as_bytes().to_vec()),
        (
            "observation-database-credential",
            observation_database_url.as_bytes().to_vec(),
        ),
        ("reconciliation-database-credential", b"disabled".to_vec()),
        ("stem-recovery-database-credential", b"disabled".to_vec()),
        (
            "supply-lifecycle-database-credential",
            supply_lifecycle_database_url.as_bytes().to_vec(),
        ),
        ("transport-key", transport.private_key_der.clone()),
    ]);
    let mut members = BTreeMap::new();
    for (name, bytes) in contents {
        let mode = if name == "cadenza-cell" { 0o500 } else { 0o400 };
        let path = profile.join(name);
        fs::write(&path, &bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        chown(&path, Some(SUPPLY_UID), Some(CELL_GID)).unwrap();
        members.insert(
            name.to_owned(),
            LocalProfileMember::File {
                digest: digest(&bytes),
                size: u64::try_from(bytes.len()).unwrap(),
                mode,
            },
        );
    }
    members.insert(
        "journal-root".to_owned(),
        LocalProfileMember::Directory { mode: 0o700 },
    );
    let manifest = LocalCellSupplyProfile {
        contract: "cadenza.cell-supply-local-profile".to_owned(),
        version: "0.1.0".to_owned(),
        environment_key: ENVIRONMENT.to_owned(),
        provider_key: SUPPLY_PROVIDER.to_owned(),
        profile_key: profile_key.to_owned(),
        cell_key: cell_key.to_owned(),
        members,
    };
    let value = serde_json::to_value(&manifest).unwrap();
    let profile_digest = canonical_sha256(&value).unwrap();
    let manifest_path = profile.join("profile.json");
    fs::write(&manifest_path, canonical_bytes(&value).unwrap()).unwrap();
    fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o400)).unwrap();
    chown(&manifest_path, Some(SUPPLY_UID), Some(CELL_GID)).unwrap();
    profile_digest
}

fn stripped_cell_executable(profile: &Path) -> Vec<u8> {
    let path = profile.join(".cadenza-cell.stripped");
    fs::copy(
        cargo_binary(option_env!("CARGO_BIN_EXE_cadenza-cell"), "cadenza-cell"),
        &path,
    )
    .unwrap();
    let output = Command::new("strip")
        .args(["--strip-unneeded", path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "failed to strip supplied Cell executable: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let executable = fs::read(&path).unwrap();
    fs::remove_file(path).unwrap();
    executable
}

fn provider_public_key_digest(seed: [u8; 32]) -> String {
    use ed25519_dalek::SigningKey;

    let key = SigningKey::from_bytes(&seed);
    let mut spki = vec![
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    spki.extend_from_slice(key.verifying_key().as_bytes());
    digest(&spki)
}

fn register_supply_authority(
    database_url: &str,
    public_key_digest: &str,
    profiles: &[(&str, &str, &str)],
) {
    assert!(!profiles.is_empty());
    let maximum_profile_count = profiles.len();
    call_supply_gateway(
        database_url,
        "CellSupply.RegisterProvider",
        "cadenza_gateway.cell_supply_register_provider",
        "register-provider",
        json!({
            "contract": "cadenza.cell-supply-provider-registration",
            "version": "0.1.0",
            "environment_key": ENVIRONMENT,
            "provider_key": SUPPLY_PROVIDER,
            "registration_revision": 1,
            "public_key_ref": "keyref://provider/local/cell-supply/1",
            "public_key_digest": public_key_digest,
            "status": "active",
            "maximum_profile_count": maximum_profile_count,
            "protocol_key": "protocol.cadenza.cell-supply.local",
            "protocol_version": "0.1.0",
        }),
    );
    for (index, (profile_key, cell_key, profile_digest)) in
        profiles.iter().copied().enumerate()
    {
        call_supply_gateway(
            database_url,
            "CellSupply.RegisterProfile",
            "cadenza_gateway.cell_supply_register_profile",
            &format!("register-profile-{}", index + 1),
            json!({
                "contract": "cadenza.cell-supply-profile",
                "version": "0.1.0",
                "environment_key": ENVIRONMENT,
                "provider_key": SUPPLY_PROVIDER,
                "provider_registration_revision": 1,
                "profile_key": profile_key,
                "profile_revision": 1,
                "cell_key": cell_key,
                "launch_profile_digest": profile_digest,
                "release_policy": "demand",
                "status": "active",
            }),
        );
    }
}

fn call_supply_gateway(
    database_url: &str,
    operation: &str,
    function: &str,
    suffix: &str,
    payload: Value,
) {
    let mut client = Client::connect(database_url, NoTls).unwrap();
    let revision = client
        .query_one(
            "SELECT authority_revision FROM cadenza.environment WHERE environment_key = $1",
            &[&ENVIRONMENT],
        )
        .unwrap()
        .get::<_, i64>(0) as u64;
    let mount = client
        .query_one(
            "SELECT capability_mount_key, cell_key, chamber_key, image_digest, image_epoch
             FROM cadenza.activated_authority_mount WHERE environment_key = $1",
            &[&ENVIRONMENT],
        )
        .unwrap();
    let invocation = json!({
        "contract": "cadenza.authority-gateway-invocation",
        "version": "0.1.0",
        "request_key": format!("request.supply.{suffix}"),
        "idempotency_key": format!("idempotency.supply.{suffix}"),
        "operation": operation,
        "environment_key": ENVIRONMENT,
        "capability_mount_key": mount.get::<_, String>(0),
        "capability_key": "authority_access",
        "capability_mode": "admin",
        "cell_key": mount.get::<_, String>(1),
        "chamber_key": mount.get::<_, String>(2),
        "image_digest": mount.get::<_, String>(3),
        "image_epoch": mount.get::<_, i64>(4) as u64,
        "primitive_definition_key": format!("task.authority.supply.{suffix}"),
        "primitive_version_key": format!("version.task.authority.supply.{suffix}.0001"),
        "subject_object_key": "actor.distribution.proof.operator",
        "runtime_principal_object_key": "actor.distribution.proof.runtime",
        "authority_revision": revision,
        "deadline_unix_ms": unix_time_ms() + 60_000,
        "maximum_result_bytes": 65_536,
        "payload": payload,
    });
    client
        .batch_execute("BEGIN; SET LOCAL ROLE cadenza_authority_gateway;")
        .unwrap();
    client
        .query_one(&format!("SELECT {function}($1::jsonb)"), &[&invocation])
        .unwrap();
    client.batch_execute("COMMIT").unwrap();
}

fn start_cell_supply(
    profile_root: &Path,
    database_url: &str,
    provider_seed: [u8; 32],
    provider_generation_key: &str,
    directory: &Path,
) -> ManagedChild {
    fs::create_dir_all(directory).unwrap();
    let config = CellSupplySupervisorConfig {
        contract: "cadenza.cell-supply-supervisor-config".to_owned(),
        version: "0.1.0".to_owned(),
        environment_key: ENVIRONMENT.to_owned(),
        provider_key: SUPPLY_PROVIDER.to_owned(),
        provider_generation_key: provider_generation_key.to_owned(),
        public_key_ref: "keyref://provider/local/cell-supply/1".to_owned(),
        public_key_digest: provider_public_key_digest(provider_seed),
        expected_owner_uid: SUPPLY_UID,
    };
    let files = [
        descriptor_file(directory, "supply-config.json", &canonical(&config)),
        descriptor_file(directory, "supply-key.bin", &provider_seed),
        descriptor_file(directory, "supply-database.txt", database_url.as_bytes()),
    ];
    let profile_root = File::open(profile_root).unwrap();
    let sources = [
        files[0].as_raw_fd(),
        profile_root.as_raw_fd(),
        files[1].as_raw_fd(),
        files[2].as_raw_fd(),
    ]
    .map(duplicate_fd);
    let raw_sources = sources.each_ref().map(AsRawFd::as_raw_fd);
    let mut command = Command::new(cargo_binary(
        option_env!("CARGO_BIN_EXE_cadenza-cell-supply"),
        "cadenza-cell-supply",
    ));
    command
        .args([
            "serve",
            "--config-fd",
            "3",
            "--profile-root-fd",
            "4",
            "--signing-key-fd",
            "5",
            "--database-credential-fd",
            "6",
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    unsafe {
        command.pre_exec(move || {
            if libc::setgroups(0, std::ptr::null()) != 0
                || libc::setgid(CELL_GID) != 0
                || libc::setuid(SUPPLY_UID) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            for (source, target) in raw_sources.iter().zip([3, 4, 5, 6]) {
                if libc::dup2(*source, target) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let child = command.spawn().unwrap();
    drop(sources);
    drop(files);
    drop(profile_root);
    ManagedChild(child)
}

fn write_launcher_config(signer: &Ed25519CellSigner, cell_uid: u32, cell_gid: u32) {
    let config = LauncherServiceConfig {
        contract: "cadenza.launcher-service-config".to_owned(),
        version: "0.1.0".to_owned(),
        cell_uid,
        cell_gid,
        cell_public_key: signer.public_key_resolution(),
        maximum_request_bytes: 16 * 1024 * 1024,
        maximum_active_chambers: 8,
        maximum_custody_ms: MAXIMUM_CHAMBER_CONTAINMENT_LIFETIME_MS,
    };
    fs::write(LAUNCHER_CONFIG, serde_json::to_vec(&config).unwrap()).unwrap();
    fs::set_permissions(LAUNCHER_CONFIG, fs::Permissions::from_mode(0o600)).unwrap();
    chown(LAUNCHER_CONFIG, Some(0), Some(0)).unwrap();
}

fn start_launcher(socket_path: &Path) -> ManagedChild {
    let listener = seqpacket_listener(socket_path);
    let source = duplicate_fd(listener.as_raw_fd());
    let raw_source = source.as_raw_fd();
    let mut command = Command::new(cargo_binary(
        option_env!("CARGO_BIN_EXE_cadenza-cell-launcher"),
        "cadenza-cell-launcher",
    ));
    command
        .args(["serve", "--socket-fd", "3"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    unsafe {
        command.pre_exec(move || {
            if libc::dup2(raw_source, 3) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = command.spawn().unwrap();
    drop(source);
    drop(listener);
    ManagedChild(child)
}

fn start_activation_issuer(
    socket_path: &Path,
    database_credential: &str,
    authority: &AuthorityOutput,
    directory: &Path,
    allowed_cell_uid: u32,
) -> ManagedChild {
    fs::create_dir_all(directory).unwrap();
    let listener = std::os::unix::net::UnixListener::bind(socket_path).unwrap();
    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o660)).unwrap();
    chown(socket_path, Some(ISSUER_UID), Some(CELL_GID)).unwrap();
    let config = ActivationIssuerServiceConfig {
        contract: "cadenza.activation-issuer-service-config".to_owned(),
        version: ACTIVATION_ISSUER_PROTOCOL_VERSION.to_owned(),
        environment_key: ENVIRONMENT.to_owned(),
        issuer_key_id: authority.issuer_key_id.clone(),
        issuer_public_key_digest: authority.issuer_public_key_digest.clone(),
        issuer_public_key: authority.issuer_public_key.clone(),
        service_uid: ISSUER_UID,
        allowed_cell_uid,
        maximum_request_bytes: 16 * 1024 * 1024,
        maximum_active_sessions: 4,
    };
    let private_key = base64::engine::general_purpose::STANDARD
        .decode(&authority.issuer_private_key_pkcs8_base64)
        .unwrap();
    let files = [
        descriptor_file(directory, "issuer-config.json", &canonical(&config)),
        descriptor_file(directory, "issuer-private-key.pk8", &private_key),
        descriptor_file(
            directory,
            "issuer-database.txt",
            database_credential.as_bytes(),
        ),
    ];
    let sources = [
        listener.as_raw_fd(),
        files[0].as_raw_fd(),
        files[1].as_raw_fd(),
        files[2].as_raw_fd(),
    ]
    .map(duplicate_fd);
    let raw_sources = sources.each_ref().map(AsRawFd::as_raw_fd);
    let mut command = Command::new(cargo_binary(
        option_env!("CARGO_BIN_EXE_cadenza-activation-issuer"),
        "cadenza-activation-issuer",
    ));
    command
        .args([
            "serve",
            "--listener-fd",
            "3",
            "--config-fd",
            "4",
            "--private-key-fd",
            "5",
            "--database-credential-fd",
            "6",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    unsafe {
        command.pre_exec(move || {
            if libc::setgroups(0, std::ptr::null()) != 0
                || libc::setgid(CELL_GID) != 0
                || libc::setuid(ISSUER_UID) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            for (source, target) in raw_sources.iter().zip([3, 4, 5, 6]) {
                if libc::dup2(*source, target) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let child = command.spawn().unwrap();
    drop(sources);
    drop(files);
    drop(listener);
    ManagedChild(child)
}

struct ManagedChild(Child);

impl Deref for ManagedChild {
    type Target = Child;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for ManagedChild {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for ManagedChild {
    fn drop(&mut self) {
        stop_child_quietly(&mut self.0);
    }
}

fn seqpacket_listener(path: &Path) -> OwnedFd {
    let _ = fs::remove_file(path);
    let socket = unsafe {
        libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0)
    };
    assert!(socket >= 0, "launcher listener socket failed");
    let socket = unsafe { OwnedFd::from_raw_fd(socket) };
    let (address, length) = unix_address(path);
    assert_eq!(
        unsafe {
            libc::bind(
                socket.as_raw_fd(),
                (&address as *const libc::sockaddr_un).cast(),
                length,
            )
        },
        0,
        "launcher listener bind failed: {}",
        std::io::Error::last_os_error()
    );
    fs::set_permissions(path, fs::Permissions::from_mode(0o660)).unwrap();
    chown(path, Some(0), Some(CELL_GID)).unwrap();
    assert_eq!(unsafe { libc::listen(socket.as_raw_fd(), 8) }, 0);
    socket
}

fn unix_address(path: &Path) -> (libc::sockaddr_un, libc::socklen_t) {
    use std::os::unix::ffi::OsStrExt;

    let bytes = path.as_os_str().as_bytes();
    let mut address: libc::sockaddr_un = unsafe { mem::zeroed() };
    assert!(!bytes.is_empty() && bytes.len() < address.sun_path.len());
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (destination, source) in address.sun_path.iter_mut().zip(bytes) {
        *destination = *source as libc::c_char;
    }
    let length = mem::size_of::<libc::sa_family_t>() + bytes.len() + 1;
    (address, libc::socklen_t::try_from(length).unwrap())
}

fn wait_for_process(child: &mut Child, label: &str) {
    thread::sleep(Duration::from_millis(150));
    if let Some(status) = child.try_wait().unwrap() {
        let mut stderr = String::new();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut stderr)
            .unwrap();
        panic!("{label} exited with {status}: {stderr}");
    }
}

fn required_env(name: &str) -> String {
    proof_config()
        .get(name)
        .unwrap_or_else(|| panic!("{name} is required in {PROOF_CONFIG_ENV}"))
        .clone()
}

fn proof_convergence_timeout() -> Duration {
    let value = proof_config()
        .get("CADENZA_PROOF_CONVERGENCE_TIMEOUT_SECONDS")
        .map(String::as_str);
    parse_proof_convergence_timeout(value)
}

fn proof_config() -> &'static BTreeMap<String, String> {
    static CONFIG: OnceLock<BTreeMap<String, String>> = OnceLock::new();
    CONFIG.get_or_init(|| {
        let path = PathBuf::from(
            std::env::var_os(PROOF_CONFIG_ENV)
                .unwrap_or_else(|| panic!("{PROOF_CONFIG_ENV} is required")),
        );
        let metadata = fs::symlink_metadata(&path)
            .unwrap_or_else(|error| panic!("cannot inspect {PROOF_CONFIG_ENV}: {error}"));
        assert!(
            metadata.file_type().is_file() && !metadata.file_type().is_symlink(),
            "{PROOF_CONFIG_ENV} must identify a regular non-symlink file"
        );
        assert_eq!(
            metadata.mode() & 0o077,
            0,
            "{PROOF_CONFIG_ENV} must not be accessible by group or other"
        );
        assert_eq!(
            metadata.uid(),
            unsafe { libc::geteuid() },
            "{PROOF_CONFIG_ENV} must be owned by the proof process identity"
        );
        let values: BTreeMap<String, String> =
            serde_json::from_slice(&fs::read(&path).unwrap_or_else(|error| {
                panic!("cannot read {PROOF_CONFIG_ENV}: {error}")
            }))
            .unwrap_or_else(|error| panic!("{PROOF_CONFIG_ENV} is invalid: {error}"));
        assert!(
            values.values().all(|value| !value.is_empty()),
            "{PROOF_CONFIG_ENV} cannot contain empty values"
        );
        values
    })
}

fn parse_proof_convergence_timeout(value: Option<&str>) -> Duration {
    let seconds = value
        .map(|value| {
            value.parse::<u64>().unwrap_or_else(|_| {
                panic!("CADENZA_PROOF_CONVERGENCE_TIMEOUT_SECONDS must be an integer")
            })
        })
        .unwrap_or(DEFAULT_PROOF_CONVERGENCE_TIMEOUT_SECONDS);
    assert!(
        (DEFAULT_PROOF_CONVERGENCE_TIMEOUT_SECONDS
            ..=MAXIMUM_PROOF_CONVERGENCE_TIMEOUT_SECONDS)
            .contains(&seconds),
        "CADENZA_PROOF_CONVERGENCE_TIMEOUT_SECONDS must be between {DEFAULT_PROOF_CONVERGENCE_TIMEOUT_SECONDS} and {MAXIMUM_PROOF_CONVERGENCE_TIMEOUT_SECONDS}"
    );
    Duration::from_secs(seconds)
}

fn cargo_binary(compile_time_path: Option<&str>, binary_name: &str) -> PathBuf {
    compile_time_path.map(PathBuf::from).unwrap_or_else(|| {
        std::env::current_exe()
            .expect("test executable path must be available")
            .parent()
            .and_then(|directory| directory.parent())
            .expect("test executable must live below the Cargo target directory")
            .join(binary_name)
    })
}

struct DatabaseRoleOutage {
    database_url: String,
    roles: Vec<String>,
    active: bool,
}

impl DatabaseRoleOutage {
    fn begin<'a>(database_url: &str, roles: impl IntoIterator<Item = &'a str>) -> Self {
        let outage = Self {
            database_url: database_url.to_owned(),
            roles: roles.into_iter().map(str::to_owned).collect(),
            active: true,
        };
        assert!(!outage.roles.is_empty());
        assert!(outage.roles.iter().all(|role| {
            !role.is_empty()
                && role.bytes().all(|byte| {
                    byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'
                })
        }));
        outage.set_login(false).unwrap();
        let mut client = Client::connect(database_url, NoTls).unwrap();
        client
            .query(
                "SELECT pg_terminate_backend(pid)
                 FROM pg_stat_activity
                 WHERE usename = ANY($1) AND pid <> pg_backend_pid()",
                &[&outage.roles],
            )
            .unwrap();
        outage
    }

    fn recover(&mut self) {
        self.set_login(true).unwrap();
        self.active = false;
    }

    fn set_login(&self, enabled: bool) -> Result<(), postgres::Error> {
        let mut client = Client::connect(&self.database_url, NoTls)?;
        let state = if enabled { "LOGIN" } else { "NOLOGIN" };
        for role in &self.roles {
            client.batch_execute(&format!("ALTER ROLE {role} {state}"))?;
        }
        Ok(())
    }
}

impl Drop for DatabaseRoleOutage {
    fn drop(&mut self) {
        if self.active {
            let _ = self.set_login(true);
        }
    }
}

fn wait_for_ready_members(
    database_url: &str,
    expected: usize,
    diagnostics: &[&Path],
) -> BTreeMap<(String, String), String> {
    let deadline = std::time::Instant::now() + proof_convergence_timeout();
    while std::time::Instant::now() < deadline {
        let mut client = Client::connect(database_url, NoTls).unwrap();
        let rows = client
            .query(
                "SELECT replica_key, slice_key, member_chamber_key
                 FROM cadenza.current_replica_member_residency
                 WHERE environment_key = $1 AND status = 'ready'
                   AND expires_at > clock_timestamp()
                 ORDER BY replica_key, slice_key",
                &[&ENVIRONMENT],
            )
            .unwrap();
        if rows.len() == expected {
            return rows
                .into_iter()
                .map(|row| {
                    (
                        (row.get::<_, String>(0), row.get::<_, String>(1)),
                        row.get::<_, String>(2),
                    )
                })
                .collect();
        }
        thread::sleep(Duration::from_secs(1));
    }
    panic!(
        "cells did not publish {expected} current ready member residencies: {}",
        read_diagnostics(diagnostics)
    );
}

fn wait_for_ready_member_on_cell(
    database_url: &str,
    replica_key: &str,
    slice_key: &str,
    cell_key: &str,
    diagnostics: &[&Path],
) -> String {
    let deadline = std::time::Instant::now() + proof_convergence_timeout();
    while std::time::Instant::now() < deadline {
        let chamber_key = Client::connect(database_url, NoTls)
            .unwrap()
            .query_opt(
                "SELECT member_chamber_key
                 FROM cadenza.current_replica_member_residency
                 WHERE environment_key = $1 AND replica_key = $2
                   AND slice_key = $3 AND cell_key = $4 AND status = 'ready'
                   AND expires_at > clock_timestamp()",
                &[&ENVIRONMENT, &replica_key, &slice_key, &cell_key],
            )
            .unwrap()
            .map(|row| row.get::<_, String>(0));
        if let Some(chamber_key) = chamber_key {
            return chamber_key;
        }
        thread::sleep(Duration::from_millis(500));
    }
    panic!(
        "{replica_key}/{slice_key} did not become ready on {cell_key}: {}",
        read_diagnostics(diagnostics)
    );
}

fn wait_for_ledger_generation(
    database_url: &str,
    cell_generation_key: &str,
    diagnostics: &[&Path],
) {
    let deadline = std::time::Instant::now() + proof_convergence_timeout();
    while std::time::Instant::now() < deadline {
        let row = Client::connect(database_url, NoTls)
            .unwrap()
            .query_one(
                "SELECT count(record.evidence_key)::bigint,
                        count(entry.evidence_key)::bigint,
                        count(DISTINCT batch.batch_key)::bigint,
                        count(DISTINCT boundary.batch_key)::bigint
                 FROM cadenza_execution.execution_evidence_record record
                 JOIN cadenza_execution.execution_evidence_batch batch
                   ON batch.environment_key = record.environment_key
                  AND batch.batch_key = record.batch_key
                 LEFT JOIN cadenza_execution.execution_evidence_custody_entry entry
                   ON entry.environment_key = record.environment_key
                  AND entry.evidence_key = record.evidence_key
                 LEFT JOIN cadenza_execution.execution_evidence_ledger_boundary boundary
                   ON boundary.environment_key = batch.environment_key
                  AND boundary.batch_key = batch.batch_key
                 WHERE record.environment_key = $1
                   AND record.cell_generation_key = $2",
                &[&ENVIRONMENT, &cell_generation_key],
            )
            .unwrap();
        let records = row.get::<_, i64>(0);
        let entries = row.get::<_, i64>(1);
        let batches = row.get::<_, i64>(2);
        let boundaries = row.get::<_, i64>(3);
        if records > 0 && entries == records && batches > 0 && boundaries == batches {
            return;
        }
        thread::sleep(Duration::from_millis(500));
    }
    panic!(
        "generation {cell_generation_key} did not reach complete ledger custody: {}",
        read_diagnostics(diagnostics)
    );
}

fn assert_ledger_generation_event(
    database_url: &str,
    cell_generation_key: &str,
    event_type: &str,
) {
    let count = Client::connect(database_url, NoTls)
        .unwrap()
        .query_one(
            "SELECT count(*)::bigint
             FROM cadenza_execution.execution_evidence_record
             WHERE environment_key = $1 AND cell_generation_key = $2
               AND event_type = $3",
            &[&ENVIRONMENT, &cell_generation_key, &event_type],
        )
        .unwrap()
        .get::<_, i64>(0);
    assert!(
        count > 0,
        "generation {cell_generation_key} omitted durable {event_type} evidence"
    );
}

fn wait_for_balanced_replica_evidence(
    database_url: &str,
    source_cell_generation_key: &str,
    first_target_cell_key: &str,
    second_target_cell_key: &str,
    diagnostics: &[&Path],
) {
    let deadline = std::time::Instant::now() + proof_convergence_timeout();
    while std::time::Instant::now() < deadline {
        let rows = Client::connect(database_url, NoTls)
            .unwrap()
            .query(
                "SELECT record->'authority'->>'target_cell_key',
                        count(*)::bigint,
                        count(DISTINCT record->'authority'->>'route_member_key')::bigint
                 FROM cadenza_execution.execution_evidence_record
                 WHERE environment_key = $1
                   AND cell_generation_key = $2
                   AND event_type = 'distribution.completed'
                   AND record->'authority'->>'operation' = 'delegate'
                   AND record->'authority'->>'target_cell_key' IN ($3, $4)
                 GROUP BY record->'authority'->>'target_cell_key'",
                &[
                    &ENVIRONMENT,
                    &source_cell_generation_key,
                    &first_target_cell_key,
                    &second_target_cell_key,
                ],
            )
            .unwrap();
        let counts = rows
            .into_iter()
            .map(|row| {
                (
                    row.get::<_, String>(0),
                    (row.get::<_, i64>(1), row.get::<_, i64>(2)),
                )
            })
            .collect::<BTreeMap<_, _>>();
        if [first_target_cell_key, second_target_cell_key]
            .iter()
            .all(|cell_key| {
                counts
                    .get(*cell_key)
                    .is_some_and(|(executions, route_members)| {
                        *executions >= 2 && *route_members == 1
                    })
            })
        {
            return;
        }
        thread::sleep(Duration::from_millis(500));
    }
    panic!(
        "source generation {source_cell_generation_key} did not durably prove balanced execution across {first_target_cell_key} and {second_target_cell_key}: {}",
        read_diagnostics(diagnostics)
    );
}

fn wait_for_restarted_ready_members(
    database_url: &str,
    expected: usize,
    diagnostics: &[&Path],
) -> BTreeMap<(String, String), String> {
    let deadline = std::time::Instant::now() + proof_convergence_timeout();
    while std::time::Instant::now() < deadline {
        let mut client = Client::connect(database_url, NoTls).unwrap();
        let rows = client
            .query(
                "SELECT replica_key, slice_key, member_chamber_key
                 FROM cadenza.current_replica_member_residency
                 WHERE environment_key = $1 AND status = 'ready'
                   AND expires_at > clock_timestamp()
                   AND ((cell_key = $2 AND cell_generation_key = $3)
                     OR (cell_key = $4 AND cell_generation_key = $5))
                 ORDER BY replica_key, slice_key",
                &[
                    &ENVIRONMENT,
                    &SOURCE_CELL,
                    &RESTARTED_SOURCE_GENERATION,
                    &TARGET_CELL,
                    &RESTARTED_TARGET_GENERATION,
                ],
            )
            .unwrap();
        if rows.len() == expected {
            return rows
                .into_iter()
                .map(|row| {
                    (
                        (row.get::<_, String>(0), row.get::<_, String>(1)),
                        row.get::<_, String>(2),
                    )
                })
                .collect();
        }
        thread::sleep(Duration::from_secs(1));
    }
    panic!(
        "restarted cells did not publish {expected} ready member residencies: {}",
        read_diagnostics(diagnostics)
    );
}

fn wait_for_stem_recovery_owner(
    database_url: &str,
    owner_cell_key: &str,
    owner_generation_key: &str,
    expected_epoch: i64,
    diagnostics: &[&Path],
) {
    let deadline = std::time::Instant::now() + proof_convergence_timeout();
    while std::time::Instant::now() < deadline {
        let row = Client::connect(database_url, NoTls)
            .unwrap()
            .query_opt(
                "SELECT lease.lease_epoch, lease.owner_cell_key,
                        lease.owner_cell_generation_key,
                        assignment.assignment_epoch, assignment.assigned_cell_key
                 FROM cadenza_reconciliation.current_stem_lease lease
                 JOIN cadenza.current_replica_assignment assignment
                   ON assignment.environment_key = lease.environment_key
                  AND assignment.replica_key = 'replica.meta.reconciliation-stem.0001'
                 WHERE lease.environment_key = $1",
                &[&ENVIRONMENT],
            )
            .unwrap();
        if row.is_some_and(|row| {
            row.get::<_, i64>(0) == expected_epoch
                && row.get::<_, String>(1) == owner_cell_key
                && row.get::<_, String>(2) == owner_generation_key
                && row.get::<_, i64>(3) == expected_epoch
                && row.get::<_, String>(4) == owner_cell_key
        }) {
            return;
        }
        thread::sleep(Duration::from_millis(500));
    }
    panic!(
        "stem custody did not recover to {owner_cell_key}/{owner_generation_key}: {}",
        read_diagnostics(diagnostics)
    );
}

fn assert_stem_takeover_evidence(
    database_url: &str,
    predecessor_cell_key: &str,
    predecessor_generation_key: &str,
    successor_cell_key: &str,
    successor_generation_key: &str,
    recovery_reason: &str,
) {
    let rows = Client::connect(database_url, NoTls)
        .unwrap()
        .query(
            "SELECT predecessor_lease_epoch, predecessor_cell_key,
                    predecessor_cell_generation_key, successor_lease_epoch,
                    successor_cell_key, successor_cell_generation_key,
                    recovery_reason, successor_assignment_cell_key,
                    successor_assignment_epoch, evidence_digest
             FROM cadenza_reconciliation.stem_recovery_evidence
             WHERE environment_key = $1
             ORDER BY successor_lease_epoch",
            &[&ENVIRONMENT],
        )
        .unwrap();
    assert_eq!(rows.len(), 1, "expected one immutable stem takeover");
    let row = &rows[0];
    assert_eq!(row.get::<_, i64>(0), 1);
    assert_eq!(row.get::<_, String>(1), predecessor_cell_key);
    assert_eq!(row.get::<_, String>(2), predecessor_generation_key);
    assert_eq!(row.get::<_, i64>(3), 2);
    assert_eq!(row.get::<_, String>(4), successor_cell_key);
    assert_eq!(row.get::<_, String>(5), successor_generation_key);
    assert_eq!(row.get::<_, String>(6), recovery_reason);
    assert_eq!(row.get::<_, String>(7), successor_cell_key);
    assert_eq!(row.get::<_, i64>(8), 2);
    assert!(row
        .get::<_, String>(9)
        .strip_prefix("sha256:")
        .is_some_and(|digest| digest.len() == 64));
}

fn read_diagnostics(paths: &[&Path]) -> String {
    paths
        .iter()
        .map(|path| {
            format!(
                "{}:\n{}",
                path.display(),
                fs::read_to_string(path).unwrap_or_else(|error| error.to_string())
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn wait_for_member_status(
    database_url: &str,
    replica_key: &str,
    slice_key: &str,
    assignment_epoch: i64,
    status: &str,
    diagnostics: &[&Path],
) -> String {
    let deadline = std::time::Instant::now() + proof_convergence_timeout();
    while std::time::Instant::now() < deadline {
        let mut client = Client::connect(database_url, NoTls).unwrap();
        if let Some(row) = client
            .query_opt(
                "SELECT member_chamber_key
                 FROM cadenza.replica_member_residency
                 WHERE environment_key = $1 AND replica_key = $2
                   AND slice_key = $3 AND assignment_epoch = $4
                   AND status = $5
                 ORDER BY observed_at DESC LIMIT 1",
                &[
                    &ENVIRONMENT,
                    &replica_key,
                    &slice_key,
                    &assignment_epoch,
                    &status,
                ],
            )
            .unwrap()
        {
            return row.get(0);
        }
        thread::sleep(Duration::from_secs(1));
    }
    panic!(
        "member {replica_key}/{slice_key}/{assignment_epoch} did not become {status}: {}",
        read_diagnostics(diagnostics)
    );
}

fn current_assignment_epoch(
    database_url: &str,
    replica_key: &str,
    cell_key: &str,
) -> i64 {
    Client::connect(database_url, NoTls)
        .unwrap()
        .query_one(
            "SELECT assignment_epoch
             FROM cadenza.current_replica_assignment
             WHERE environment_key = $1 AND replica_key = $2
               AND assigned_cell_key = $3 AND state = 'assigned'",
            &[&ENVIRONMENT, &replica_key, &cell_key],
        )
        .unwrap()
        .get(0)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ActorAssignmentProof {
    epoch: i64,
    owner_cell_key: String,
    owner_chamber_key: String,
}

fn actor_assignment(database_url: &str) -> ActorAssignmentProof {
    let row = Client::connect(database_url, NoTls)
        .unwrap()
        .query_one(
            "SELECT epoch.actor_assignment_epoch, epoch.owner_cell_key,
                    epoch.owner_chamber_key
             FROM cadenza_actor.current_assignment current
             JOIN cadenza_actor.assignment_epoch epoch
               ON epoch.environment_key = current.environment_key
              AND epoch.actor_object_key = current.actor_object_key
              AND epoch.actor_state_key_digest = current.actor_state_key_digest
              AND epoch.actor_assignment_epoch = current.actor_assignment_epoch
             WHERE current.environment_key = $1
               AND current.actor_object_key = $2
               AND current.actor_state_key_digest = $3",
            &[&ENVIRONMENT, &ACTOR_OBJECT, &digest(b"counter.definitive")],
        )
        .unwrap();
    ActorAssignmentProof {
        epoch: row.get(0),
        owner_cell_key: row.get(1),
        owner_chamber_key: row.get(2),
    }
}

fn actor_state(database_url: &str) -> (i64, Value) {
    let row = Client::connect(database_url, NoTls)
        .unwrap()
        .query_one(
            "SELECT state_version, durable_state
             FROM cadenza_actor.current_state
             WHERE environment_key = $1 AND actor_object_key = $2
               AND actor_state_key_digest = $3",
            &[&ENVIRONMENT, &ACTOR_OBJECT, &digest(b"counter.definitive")],
        )
        .unwrap();
    (row.get(0), row.get(1))
}

fn wait_for_actor_evidence(
    database_url: &str,
    cell_generation_key: &str,
    event_type: &str,
    diagnostics: &[&Path],
) {
    let deadline = std::time::Instant::now() + proof_convergence_timeout();
    while std::time::Instant::now() < deadline {
        let count = Client::connect(database_url, NoTls)
            .unwrap()
            .query_one(
                "SELECT count(*)::bigint
                 FROM cadenza_execution.execution_evidence_record
                 WHERE environment_key = $1 AND cell_generation_key = $2
                   AND event_type = $3",
                &[&ENVIRONMENT, &cell_generation_key, &event_type],
            )
            .unwrap()
            .get::<_, i64>(0);
        if count > 0 {
            return;
        }
        thread::sleep(Duration::from_millis(500));
    }
    panic!(
        "generation {cell_generation_key} omitted {event_type}: {}",
        read_diagnostics(diagnostics)
    );
}

fn member_status_exists(
    database_url: &str,
    replica_key: &str,
    slice_key: &str,
    assignment_epoch: i64,
    status: &str,
) -> bool {
    Client::connect(database_url, NoTls)
        .unwrap()
        .query_opt(
            "SELECT 1
             FROM cadenza.replica_member_residency
             WHERE environment_key = $1 AND replica_key = $2
               AND slice_key = $3 AND assignment_epoch = $4 AND status = $5
             LIMIT 1",
            &[
                &ENVIRONMENT,
                &replica_key,
                &slice_key,
                &assignment_epoch,
                &status,
            ],
        )
        .unwrap()
        .is_some()
}

fn member_observed_at(
    database_url: &str,
    replica_key: &str,
    slice_key: &str,
    assignment_epoch: i64,
) -> i64 {
    Client::connect(database_url, NoTls)
        .unwrap()
        .query_one(
            "SELECT floor(extract(epoch FROM observed_at) * 1000)::bigint
             FROM cadenza.current_replica_member_residency
             WHERE environment_key = $1 AND replica_key = $2
               AND slice_key = $3 AND assignment_epoch = $4",
            &[&ENVIRONMENT, &replica_key, &slice_key, &assignment_epoch],
        )
        .unwrap()
        .get(0)
}

fn wait_for_member_renewal(
    database_url: &str,
    replica_key: &str,
    slice_key: &str,
    assignment_epoch: i64,
    previous_observed_at: i64,
) {
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    while std::time::Instant::now() < deadline {
        if member_observed_at(database_url, replica_key, slice_key, assignment_epoch)
            > previous_observed_at
        {
            return;
        }
        thread::sleep(Duration::from_secs(1));
    }
    panic!("member {replica_key}/{slice_key}/{assignment_epoch} did not renew");
}

fn wait_for_current_generation(database_url: &str, cell_key: &str, generation_key: &str) {
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while std::time::Instant::now() < deadline {
        let mut client = Client::connect(database_url, NoTls).unwrap();
        let ready = client
            .query_opt(
                "SELECT 1 FROM cadenza_reconciliation.current_cell_generation
                 WHERE environment_key = $1 AND cell_key = $2
                   AND cell_generation_key = $3 AND lifecycle = 'ready'
                   AND expires_at > clock_timestamp()",
                &[&ENVIRONMENT, &cell_key, &generation_key],
            )
            .unwrap()
            .is_some();
        if ready {
            return;
        }
        thread::sleep(Duration::from_millis(250));
    }
    panic!("current Cell generation did not become ready");
}

fn wait_for_supply_provider_generation(database_url: &str, epoch: i64) {
    let deadline = std::time::Instant::now() + proof_convergence_timeout();
    while std::time::Instant::now() < deadline {
        let ready = Client::connect(database_url, NoTls)
            .unwrap()
            .query_opt(
                "SELECT 1
                 FROM cadenza_reconciliation.current_cell_supply_provider_generation
                 WHERE environment_key = $1 AND provider_key = $2
                   AND generation_epoch = $3 AND lifecycle = 'ready'
                   AND expires_at > clock_timestamp()",
                &[&ENVIRONMENT, &SUPPLY_PROVIDER, &epoch],
            )
            .unwrap()
            .is_some();
        if ready {
            return;
        }
        thread::sleep(Duration::from_millis(250));
    }
    panic!("supply provider generation {epoch} did not become ready");
}

fn wait_for_supply_cell_generations(
    database_url: &str,
    cell_keys: &[&str],
) -> BTreeMap<String, String> {
    let deadline = std::time::Instant::now() + proof_convergence_timeout();
    while std::time::Instant::now() < deadline {
        let rows = Client::connect(database_url, NoTls)
            .unwrap()
            .query(
                "SELECT cell_key, cell_generation_key
                 FROM cadenza_reconciliation.current_cell_generation
                 WHERE environment_key = $1 AND cell_key = ANY($2)
                   AND lifecycle = 'ready' AND expires_at > clock_timestamp()
                 ORDER BY cell_key",
                &[&ENVIRONMENT, &cell_keys],
            )
            .unwrap();
        if rows.len() == cell_keys.len() {
            return rows
                .into_iter()
                .map(|row| (row.get::<_, String>(0), row.get::<_, String>(1)))
                .collect();
        }
        thread::sleep(Duration::from_millis(500));
    }
    panic!("demand Cell generations did not become ready");
}

fn wait_for_replaced_supply_cell_generations(
    database_url: &str,
    cell_keys: &[&str],
    previous: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let deadline = std::time::Instant::now() + proof_convergence_timeout();
    while std::time::Instant::now() < deadline {
        let current = Client::connect(database_url, NoTls)
            .unwrap()
            .query(
                "SELECT cell_key, cell_generation_key
                 FROM cadenza_reconciliation.current_cell_generation
                 WHERE environment_key = $1 AND cell_key = ANY($2)
                   AND lifecycle = 'ready' AND expires_at > clock_timestamp()
                 ORDER BY cell_key",
                &[&ENVIRONMENT, &cell_keys],
            )
            .unwrap()
            .into_iter()
            .map(|row| (row.get::<_, String>(0), row.get::<_, String>(1)))
            .collect::<BTreeMap<_, _>>();
        if current.len() == cell_keys.len()
            && current.iter().all(|(cell_key, generation_key)| {
                previous.get(cell_key) != Some(generation_key)
            })
        {
            return current;
        }
        thread::sleep(Duration::from_millis(500));
    }
    panic!("replacement demand Cell generations did not become ready");
}

fn wait_for_supply_profiles_dormant(database_url: &str, cell_keys: &[&str]) {
    let deadline = std::time::Instant::now() + proof_convergence_timeout();
    while std::time::Instant::now() < deadline {
        let count = Client::connect(database_url, NoTls)
            .unwrap()
            .query_one(
                "SELECT count(*)::bigint
                 FROM cadenza_reconciliation.current_cell_supply_observation
                 WHERE environment_key = $1 AND cell_key = ANY($2)
                   AND state = 'dormant'",
                &[&ENVIRONMENT, &cell_keys],
            )
            .unwrap()
            .get::<_, i64>(0);
        if usize::try_from(count).unwrap() == cell_keys.len() {
            return;
        }
        thread::sleep(Duration::from_millis(500));
    }
    panic!("demand supply profiles did not become dormant");
}

fn assert_supply_cells_stopped(database_url: &str, cell_keys: &[&str]) {
    let count = Client::connect(database_url, NoTls)
        .unwrap()
        .query_one(
            "SELECT count(*)::bigint
             FROM cadenza_reconciliation.current_cell_generation
             WHERE environment_key = $1 AND cell_key = ANY($2)
               AND lifecycle = 'stopped'",
            &[&ENVIRONMENT, &cell_keys],
        )
        .unwrap()
        .get::<_, i64>(0);
    assert_eq!(usize::try_from(count).unwrap(), cell_keys.len());
}

fn acquire_initial_stem_lease(database_url: &str, generation_key: &str) {
    let mut client = Client::connect(database_url, NoTls).unwrap();
    let request = json!({
        "contract": "cadenza.reconciliation-operation-request",
        "version": "0.1.0",
        "request_key": "request.reconciliation.acquire-initial-lease.1",
        "idempotency_key": "idempotency.reconciliation.acquire-initial-lease.1",
        "operation": "acquire_initial_lease",
        "environment_key": ENVIRONMENT,
        "deadline_unix_ms": unix_time_ms() + 60_000,
        "payload": {
            "owner_cell_key": SOURCE_CELL,
            "owner_cell_generation_key": generation_key,
            "requested_duration_ms": 300_000,
        },
    });
    client
        .batch_execute("BEGIN; SET LOCAL ROLE cadenza_reconciliation_operator;")
        .unwrap();
    client
        .query_one(
            "SELECT cadenza_reconciliation.acquire_initial_stem_lease($1::jsonb)",
            &[&request],
        )
        .unwrap();
    client.batch_execute("COMMIT").unwrap();
}

fn replace_target_desired_state<const N: usize>(
    database_url: &str,
    desired_state_revision: u64,
    desired_replica_count: u64,
    allowed_cell_keys: [&str; N],
    suffix: &str,
) {
    let allowed_cell_keys = allowed_cell_keys.into_iter().collect::<Vec<_>>();
    let mut client = Client::connect(database_url, NoTls).unwrap();
    let revision = client
        .query_one(
            "SELECT authority_revision FROM cadenza.environment WHERE environment_key = $1",
            &[&ENVIRONMENT],
        )
        .unwrap()
        .get::<_, i64>(0) as u64;
    let mount = client
        .query_one(
            "SELECT capability_mount_key, cell_key, chamber_key,
                    image_digest, image_epoch
             FROM cadenza.activated_authority_mount
             WHERE environment_key = $1",
            &[&ENVIRONMENT],
        )
        .unwrap();
    let capability_mount_key = mount.get::<_, String>(0);
    let authority_cell_key = mount.get::<_, String>(1);
    let authority_chamber_key = mount.get::<_, String>(2);
    let authority_image_digest = mount.get::<_, String>(3);
    let authority_image_epoch = mount.get::<_, i64>(4) as u64;
    let invocation = json!({
        "contract": "cadenza.authority-gateway-invocation",
        "version": "0.1.0",
        "request_key": format!("request.reconciliation.replace-desired-state.{desired_state_revision}.{suffix}"),
        "idempotency_key": format!("idempotency.reconciliation.replace-desired-state.{desired_state_revision}.{suffix}"),
        "operation": "Reconciliation.ReplaceDesiredState",
        "environment_key": ENVIRONMENT,
        "capability_mount_key": capability_mount_key,
        "capability_key": "authority_access",
        "capability_mode": "admin",
        "cell_key": authority_cell_key,
        "chamber_key": authority_chamber_key,
        "image_digest": authority_image_digest,
        "image_epoch": authority_image_epoch,
        "primitive_definition_key": format!("task.authority.reconciliation.replace-desired-state.{desired_state_revision}"),
        "primitive_version_key": format!("version.task.authority.reconciliation.replace-desired-state.{desired_state_revision}.0001"),
        "subject_object_key": "actor.distribution.proof.operator",
        "runtime_principal_object_key": "actor.distribution.proof.runtime",
        "authority_revision": revision,
        "deadline_unix_ms": unix_time_ms() + 60_000,
        "maximum_result_bytes": 1_048_576,
        "payload": {
            "contract": "cadenza.placement-desired-state",
            "version": "0.1.0",
            "environment_key": ENVIRONMENT,
            "unit_key": "unit.business.target",
            "desired_state_revision": desired_state_revision,
            "desired_replica_count": desired_replica_count,
            "minimum_replica_count": 0,
            "maximum_replica_count": 2,
            "automation_mode": "automatic",
            "allowed_cell_keys": allowed_cell_keys,
        },
    });
    client
        .batch_execute("BEGIN; SET LOCAL ROLE cadenza_reconciliation_operator;")
        .unwrap();
    client
        .query_one(
            "SELECT cadenza_reconciliation.replace_desired_state($1::jsonb)",
            &[&invocation],
        )
        .unwrap();
    client.batch_execute("COMMIT").unwrap();
}

fn reconciliation_plan_count(database_url: &str) -> i64 {
    Client::connect(database_url, NoTls)
        .unwrap()
        .query_one(
            "SELECT count(*) FROM cadenza_reconciliation.plan WHERE environment_key = $1",
            &[&ENVIRONMENT],
        )
        .unwrap()
        .get(0)
}

fn wait_for_reconciliation_quiescence(database_url: &str) {
    let deadline = std::time::Instant::now() + proof_convergence_timeout();
    while std::time::Instant::now() < deadline {
        let quiescent = Client::connect(database_url, NoTls)
            .unwrap()
            .query_one(
                "SELECT COALESCE((
                     SELECT jsonb_array_length(plan.plan -> 'actions') = 0
                        AND plan.committed_input_revision = state.input_revision
                        AND plan.committed_control_revision = state.control_revision
                     FROM cadenza_reconciliation.plan AS plan
                     WHERE plan.environment_key = state.environment_key
                     ORDER BY plan.committed_at DESC
                     LIMIT 1
                 ), false)
                 FROM cadenza_reconciliation.environment_state AS state
                 WHERE state.environment_key = $1",
                &[&ENVIRONMENT],
            )
            .unwrap()
            .get::<_, bool>(0);
        if quiescent {
            return;
        }
        thread::sleep(Duration::from_millis(250));
    }
    panic!("reconciliation did not reach a current zero-action plan");
}

fn wait_for_route_count(
    database_url: &str,
    responsibility_kind: &str,
    responsibility_key: &str,
    expected_count: usize,
) {
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    while std::time::Instant::now() < deadline {
        if route_members(database_url, responsibility_kind, responsibility_key, 1).len()
            == expected_count
        {
            return;
        }
        thread::sleep(Duration::from_secs(1));
    }
    panic!("route member count did not converge to {expected_count}");
}

fn wait_for_empty_route(
    database_url: &str,
    responsibility_kind: &str,
    responsibility_key: &str,
    route_epoch: u64,
) {
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    while std::time::Instant::now() < deadline {
        if route_members(
            database_url,
            responsibility_kind,
            responsibility_key,
            route_epoch,
        )
        .is_empty()
        {
            return;
        }
        thread::sleep(Duration::from_secs(1));
    }
    panic!("withdrawn route remained authoritative");
}

fn wait_for_applied_route_catalog(
    database_url: &str,
    cell_key: &str,
    cell_generation_key: &str,
    diagnostics: &[&Path],
) {
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    let mut last_expected = None;
    let mut last_applied = None;
    while std::time::Instant::now() < deadline {
        let mut client = Client::connect(database_url, NoTls).unwrap();
        let projection = client
            .query_one(
                "SELECT cadenza_runtime_convergence.read_cell_convergence_projection($1, $2, $3)",
                &[&ENVIRONMENT, &cell_key, &cell_generation_key],
            )
            .unwrap()
            .get::<_, Value>(0);
        let expected_digest = canonical_sha256(&projection["route_catalog"]).unwrap();
        let applied_digest = client
            .query_opt(
                "SELECT projection_digest
                 FROM cadenza_reconciliation.current_cell_generation
                 WHERE environment_key = $1 AND cell_key = $2
                   AND cell_generation_key = $3 AND lifecycle = 'ready'",
                &[&ENVIRONMENT, &cell_key, &cell_generation_key],
            )
            .unwrap()
            .map(|row| row.get::<_, String>(0));
        if applied_digest.as_deref() == Some(expected_digest.as_str()) {
            return;
        }
        last_expected = Some(expected_digest);
        last_applied = applied_digest;
        thread::sleep(Duration::from_millis(250));
    }
    panic!(
        "Cell did not publish the current route-catalog digest: expected={last_expected:?} applied={last_applied:?}\n{}",
        read_diagnostics(diagnostics)
    );
}

fn route_members(
    database_url: &str,
    responsibility_kind: &str,
    responsibility_key: &str,
    route_epoch: u64,
) -> Vec<Value> {
    let mut client = Client::connect(database_url, NoTls).unwrap();
    let route_epoch = i64::try_from(route_epoch).unwrap();
    let value = client
        .query_one(
            "SELECT cadenza_distribution.read_route_members($1, $2, $3, $4, clock_timestamp())",
            &[&ENVIRONMENT, &responsibility_kind, &responsibility_key, &route_epoch],
        )
        .unwrap()
        .get::<_, Option<Value>>(0)
        .expect("route-member projection is unavailable");
    serde_json::from_value(value).expect("route-member projection is invalid")
}

fn runtime_components(rootfs: &Path) -> RuntimeComponentDigests {
    RuntimeComponentDigests {
        chamber_artifact_digest: digest_file(
            &rootfs.join("opt/cadenza/bin/cadenza-chamber"),
        ),
        node_artifact_digest: digest_file(&rootfs.join("opt/cadenza/bin/node")),
        core_artifact_digest: digest_file(&rootfs.join("opt/cadenza/core/index.mjs")),
        adapter_artifact_digest: digest_file(
            &rootfs
                .join("opt/cadenza/adapters/typescript/artifact/adapter-artifact.json"),
        ),
        dependency_lock_digest: digest_file(
            &rootfs.join("opt/cadenza/adapters/typescript/package-lock.json"),
        ),
    }
}

fn available_endpoint() -> String {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .to_string()
}

fn install_rootfs(staging: &Path, digest: &str) {
    let destination = Path::new("/var/lib/cadenza/rootfs").join(format!(
        "sha256-{}",
        digest.strip_prefix("sha256:").unwrap()
    ));
    if destination.exists() {
        return;
    }
    fs::create_dir(&destination).unwrap();
    let status = Command::new("cp")
        .args(["-a", "--"])
        .arg(staging.join("."))
        .arg(&destination)
        .status()
        .unwrap();
    assert!(status.success());
}

fn clean_runtime_baseline() {
    let output = Command::new(RUNSC)
        .arg("--root=/run/cadenza/runsc")
        .arg("list")
        .arg("--format=json")
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(
        runsc_list_is_empty(&output.stdout),
        "gVisor baseline is not empty"
    );
    let bundle_root = Path::new("/var/lib/cadenza/bundles");
    for entry in fs::read_dir(bundle_root).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_dir() {
            fs::remove_dir_all(entry.path()).unwrap();
        } else {
            fs::remove_file(entry.path()).unwrap();
        }
    }
}

fn assert_runtime_clean(endpoints: &[String], temporary: &Path) {
    for _ in 0..100 {
        let runsc = Command::new(RUNSC)
            .arg("--root=/run/cadenza/runsc")
            .arg("list")
            .arg("--format=json")
            .output()
            .unwrap();
        let bundles_empty = fs::read_dir("/var/lib/cadenza/bundles")
            .unwrap()
            .next()
            .is_none();
        if runsc_list_is_empty(&runsc.stdout) && bundles_empty {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let runsc = Command::new(RUNSC)
        .arg("--root=/run/cadenza/runsc")
        .arg("list")
        .arg("--format=json")
        .output()
        .unwrap();
    assert!(
        runsc_list_is_empty(&runsc.stdout),
        "gVisor containers remain after drain"
    );
    assert!(
        fs::read_dir("/var/lib/cadenza/bundles")
            .unwrap()
            .next()
            .is_none(),
        "launcher bundles remain after drain"
    );
    for endpoint in endpoints {
        assert!(
            TcpStream::connect(endpoint).is_err(),
            "cell listener remains open"
        );
    }
    let cgroups = find_cadenza_cgroups(Path::new("/sys/fs/cgroup"), 0);
    assert!(cgroups.is_empty(), "Cadenza cgroups remain: {cgroups:?}");
    assert!(temporary.exists());
}

fn wait_for_launcher_cleanup() {
    wait_for_launcher_bundles(&BTreeSet::new());
}

fn wait_for_launcher_bundles(expected: &BTreeSet<String>) {
    for _ in 0..100 {
        let current = fs::read_dir("/var/lib/cadenza/bundles")
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect::<BTreeSet<_>>();
        if &current == expected {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("launcher bundles differ after bounded cleanup wait");
}

fn current_cell_bundle_ids(database_url: &str, cell_key: &str) -> BTreeSet<String> {
    Client::connect(database_url, NoTls)
        .unwrap()
        .query(
            "SELECT member_chamber_key, image_epoch
             FROM cadenza.current_replica_member_residency
             WHERE environment_key = $1 AND cell_key = $2 AND status = 'ready'",
            &[&ENVIRONMENT, &cell_key],
        )
        .unwrap()
        .into_iter()
        .map(|row| format!("{}-epoch-{}", row.get::<_, String>(0), row.get::<_, i64>(1)))
        .collect()
}

fn runsc_list_is_empty(bytes: &[u8]) -> bool {
    match serde_json::from_slice::<Value>(bytes).unwrap() {
        Value::Null => true,
        Value::Array(values) => values.is_empty(),
        _ => false,
    }
}

fn find_cadenza_cgroups(path: &Path, depth: usize) -> Vec<PathBuf> {
    if depth > 6 {
        return vec![];
    }
    let mut found = Vec::new();
    let Ok(entries) = fs::read_dir(path) else {
        return found;
    };
    for entry in entries.flatten() {
        if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            continue;
        }
        let candidate = entry.path();
        if entry.file_name().to_string_lossy().contains("cadenza") {
            found.push(candidate.clone());
        }
        found.extend(find_cadenza_cgroups(&candidate, depth + 1));
    }
    found
}

fn stop_child(child: &mut Child) {
    if child.try_wait().unwrap().is_none() {
        unsafe {
            libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
        }
        for _ in 0..100 {
            if child.try_wait().unwrap().is_some() {
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
        child.kill().unwrap();
        child.wait().unwrap();
    }
}

fn stop_child_quietly(child: &mut Child) {
    let Ok(None) = child.try_wait() else {
        return;
    };
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
    for _ in 0..100 {
        match child.try_wait() {
            Ok(Some(_)) | Err(_) => return,
            Ok(None) => thread::sleep(Duration::from_millis(20)),
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn write_frame<T: Serialize>(stream: &mut UnixStream, value: &T) {
    let bytes = canonical(value);
    stream
        .write_all(&u32::try_from(bytes.len()).unwrap().to_be_bytes())
        .unwrap();
    stream.write_all(&bytes).unwrap();
    stream.flush().unwrap();
}

fn read_frame<T: DeserializeOwned>(stream: &mut UnixStream) -> T {
    try_read_frame(stream).unwrap()
}

fn try_read_frame<T: DeserializeOwned>(stream: &mut UnixStream) -> std::io::Result<T> {
    let mut length = [0_u8; 4];
    stream.read_exact(&mut length)?;
    let length = usize::try_from(u32::from_be_bytes(length)).unwrap();
    assert!((1..=65_536).contains(&length));
    let mut bytes = vec![0_u8; length];
    stream.read_exact(&mut bytes)?;
    serde_json::from_slice(&bytes).map_err(std::io::Error::other)
}

fn descriptor_file(directory: &Path, name: &str, bytes: &[u8]) -> File {
    let path = directory.join(name);
    fs::write(&path, bytes).unwrap();
    let mut file = OpenOptions::new().read(true).open(path).unwrap();
    file.seek(SeekFrom::Start(0)).unwrap();
    file
}

fn duplicate_fd(fd: RawFd) -> OwnedFd {
    let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 20) };
    assert!(duplicate >= 20);
    unsafe { OwnedFd::from_raw_fd(duplicate) }
}

fn write_json(path: &Path, value: &Value) {
    fs::write(path, canonical(value)).unwrap();
}

fn read_json<T: DeserializeOwned>(path: &Path) -> T {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn canonical<T: Serialize>(value: &T) -> Vec<u8> {
    canonical_bytes(&serde_json::to_value(value).unwrap()).unwrap()
}

fn generation(cell_key: &str, generation_key: &str) -> CellGenerationIdentity {
    CellGenerationIdentity {
        environment_key: ENVIRONMENT.to_owned(),
        cell_key: cell_key.to_owned(),
        cell_generation_key: generation_key.to_owned(),
    }
}

fn lane_name(lane: &ChamberLane) -> &'static str {
    match lane {
        ChamberLane::Business => "business",
        ChamberLane::MetaSupport => "meta_support",
        ChamberLane::TrustedControl => "trusted_control",
    }
}

fn task(key: &str, source: &str, wiring: RuntimeTaskWiring) -> RuntimeTaskDefinition {
    RuntimeTaskDefinition {
        key: key.to_owned(),
        version_key: format!("version.{key}.0001"),
        name: key.to_owned(),
        description: format!("Two-cell proof fixture {key}"),
        kind: RuntimeTaskKind::Task,
        handler: RuntimeCallable {
            handler_slot: format!("{key}.handler"),
            language_id: "typescript".to_owned(),
            source_format: "expression".to_owned(),
            source: source.to_owned(),
            source_digest: digest(source.as_bytes()),
        },
        option_callables: BTreeMap::new(),
        options: Map::new(),
        wiring,
        actor_binding: None,
    }
}

fn digest(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}

fn digest_file(path: &Path) -> String {
    digest(&fs::read(path).unwrap())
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

struct ProofDirectory {
    path: PathBuf,
}

impl ProofDirectory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "cadenza-two-cell-proof-{}-{}",
            std::process::id(),
            unix_time_ms()
        ));
        fs::create_dir(&path).unwrap();
        Self { path }
    }
}

impl Drop for ProofDirectory {
    fn drop(&mut self) {
        if std::env::var_os("CADENZA_PRESERVE_PROOF_DIRECTORY").is_some() {
            eprintln!("preserved proof directory: {}", self.path.display());
            return;
        }
        let _ = fs::remove_dir_all(&self.path);
    }
}
